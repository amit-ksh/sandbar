//! The calls the gateway itself makes to envd. Everything else a caller says to envd goes through [`crate::proxy`]
//! unread.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::time::{Instant, sleep, timeout};

use crate::clock;
use crate::cluster::{Cluster, Fault, Io, To};

pub const PORT: u16 = 49_983;
const VERSION: &str = "x-envd-version";
pub const TOKEN: &str = "x-access-token";
/// Root's, and out of the way of an image's own files.
const VARIABLES: &str = "/var/lib/sandbar/variables.json";
/// The most that is read of an answer.
const LONGEST: usize = 4 * 1024 * 1024;
const ONE_TRY: Duration = Duration::from_secs(5);
const TO_DIAL: Duration = Duration::from_secs(3);
const BETWEEN_TRIES: Duration = Duration::from_millis(10);

/// Speaks HTTP/1.1 over a connection into a machine.
pub async fn speak(io: Box<dyn Io>) -> Result<SendRequest<Body>, hyper::Error> {
    // As E2B's proxy writes them. Names have no case, but there are programs that look for `Host:` as it is.
    let mut builder = hyper::client::conn::http1::Builder::new();
    let (sender, connection) = builder.title_case_headers(true).handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "a connection into a sandbox ended");
        }
    });
    Ok(sender)
}

pub async fn ask(
    cluster: &dyn Cluster,
    vm: &str,
    request: Request<Body>,
) -> Result<axum::http::Response<hyper::body::Incoming>, Fault> {
    let away = |error: hyper::Error| Fault::Unavailable(format!("envd did not answer: {error}"));
    let dialed = timeout(TO_DIAL, cluster.dial(vm, &To::Loopback, PORT)).await;
    let io = dialed.map_err(|_| Fault::Unavailable("the way to envd did not open in time".to_owned()))??;
    speak(io).await.map_err(away)?.send_request(request).await.map_err(away)
}

async fn in_time<T>(asked: impl Future<Output = Result<T, Fault>>) -> Result<T, Fault> {
    let late = |_| Fault::Unavailable("envd did not answer in time".to_owned());
    timeout(ONE_TRY, asked).await.map_err(late)?
}

/// What envd is told each time a sandbox starts, wakes or is forked.
#[derive(Debug, Default)]
pub struct Greeting<'a> {
    pub token: Option<&'a str>,
    /// Takes the place of all it was told before.
    pub env: Option<&'a BTreeMap<String, String>>,
    /// Whom its commands run as when they do not say, and where. It keeps what it has when this is not said.
    pub user: Option<&'a str>,
    pub workdir: Option<&'a str>,
}

/// Tells envd who it is now, and answers its version.
///
/// The token it is given need not be the one it has: a fork wakes with its source's. envd takes the new one because
/// its hash is what the metadata service says of this machine, and lets the old one go. The time is given too, since
/// a machine that slept wakes with the clock it had.
pub async fn greet(cluster: &dyn Cluster, vm: &str, greeting: Greeting<'_>, within: Duration) -> Result<String, Fault> {
    let until = Instant::now() + within;
    loop {
        let mut body = serde_json::json!({
            // The tunnel reaches a loopback by itself. envd would need a socat in the image.
            "exposeLocalhostPorts": false,
            "timestamp": clock::text(clock::now()),
        });
        for (name, value) in
            [("accessToken", greeting.token), ("defaultUser", greeting.user), ("defaultWorkdir", greeting.workdir)]
        {
            if let Some(value) = value {
                body[name] = value.into();
            }
        }
        if let Some(env) = greeting.env {
            body["envVars"] = serde_json::json!(env);
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri("/init")
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .map_err(|error| Fault::Internal(error.to_string()))?;
        let tried = Instant::now();
        let fault = match in_time(ask(cluster, vm, request)).await {
            Ok(answer) if answer.status() == StatusCode::NO_CONTENT => {
                let version = answer.headers().get(VERSION).and_then(|value| value.to_str().ok());
                return Ok(version.unwrap_or("0.0.0").to_owned());
            }
            Ok(answer) => Fault::Internal(format!("envd refused its identity: {}", answer.status())),
            Err(fault @ Fault::Missing(_)) => return Err(fault),
            Err(fault) => fault,
        };
        if Instant::now() >= until {
            return Err(fault);
        }
        // One that boots does not listen at first. Anything slower than that is worth a word.
        if tried.elapsed() > Duration::from_secs(1) {
            tracing::warn!(vm, %fault, ms = tried.elapsed().as_millis(), "envd is asked again");
        }
        sleep(BETWEEN_TRIES).await;
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Metrics {
    pub ts: i64,
    pub cpu_count: i64,
    pub cpu_used_pct: f64,
    pub mem_total: i64,
    pub mem_used: i64,
    pub mem_cache: i64,
    pub disk_used: i64,
    pub disk_total: i64,
}

fn file(method: Method, path: &str, token: Option<&str>) -> axum::http::request::Builder {
    let path = percent_encoding::utf8_percent_encode(path, percent_encoding::NON_ALPHANUMERIC);
    let request = Request::builder()
        .method(method)
        .uri(format!("/files?path={path}&username=root"))
        .header(header::HOST, "localhost");
    match token {
        Some(token) => request.header(TOKEN, token),
        None => request,
    }
}

async fn read(answer: axum::http::Response<hyper::body::Incoming>) -> Result<axum::body::Bytes, Fault> {
    let body = Limited::new(answer.into_body(), LONGEST).collect().await;
    body.map(http_body_util::Collected::to_bytes).map_err(|error| Fault::Unavailable(error.to_string()))
}

/// Writes a file as root, in place of one that is there.
pub async fn write(
    cluster: &dyn Cluster,
    vm: &str,
    token: Option<&str>,
    path: &str,
    size: u64,
    content: Body,
) -> Result<(), Fault> {
    let request = file(Method::POST, path, token)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, size)
        .body(content)
        .map_err(|error| Fault::Internal(error.to_string()))?;
    let answer = ask(cluster, vm, request).await?;
    if answer.status() == StatusCode::OK {
        return Ok(());
    }
    Err(Fault::Internal(format!("envd did not take a file: {}", answer.status())))
}

/// The variables a machine's commands have.
pub async fn variables(cluster: &dyn Cluster, vm: &str, token: &str) -> Result<BTreeMap<String, String>, Fault> {
    let request = Request::get("/envs")
        .header(header::HOST, "localhost")
        .header(TOKEN, token)
        .body(Body::empty())
        .map_err(|error| Fault::Internal(error.to_string()))?;
    let answer = in_time(ask(cluster, vm, request)).await?;
    if answer.status() != StatusCode::OK {
        return Err(Fault::Unavailable(format!("envd did not say its variables: {}", answer.status())));
    }
    serde_json::from_slice(&read(answer).await?).map_err(|error| Fault::Internal(format!("envd's variables: {error}")))
}

/// Puts the variables a machine's commands have on its disk, for when its memory goes: envd has them nowhere else.
pub async fn put_variables_by(cluster: &dyn Cluster, vm: &str, token: &str) -> Result<(), Fault> {
    let variables = serde_json::json!(variables(cluster, vm, token).await?).to_string();
    let size = variables.len() as u64;
    in_time(write(cluster, vm, Some(token), VARIABLES, size, Body::from(variables))).await
}

/// The variables that were put by. None when there never were any.
pub async fn variables_put_by(cluster: &dyn Cluster, vm: &str, token: &str) -> Result<BTreeMap<String, String>, Fault> {
    let request = file(Method::GET, VARIABLES, Some(token))
        .body(Body::empty())
        .map_err(|error| Fault::Internal(error.to_string()))?;
    let answer = in_time(ask(cluster, vm, request)).await?;
    match answer.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Ok(BTreeMap::new()),
        status => return Err(Fault::Unavailable(format!("envd did not give the variables back: {status}"))),
    }
    let mut variables: BTreeMap<String, String> = serde_json::from_slice(&read(answer).await?)
        .map_err(|error| Fault::Internal(format!("the variables put by: {error}")))?;
    // envd's own say which sandbox it is, and this may be another by now.
    variables.retain(|name, _| !name.starts_with("E2B_"));
    Ok(variables)
}

pub async fn metrics(cluster: &dyn Cluster, vm: &str, token: &str) -> Result<Metrics, Fault> {
    let request = Request::get("/metrics")
        .header(header::HOST, "localhost")
        .header(TOKEN, token)
        .body(Body::empty())
        .map_err(|error| Fault::Internal(error.to_string()))?;
    let answer = in_time(ask(cluster, vm, request)).await?;
    if answer.status() != StatusCode::OK {
        return Err(Fault::Unavailable(format!("envd gave no metrics: {}", answer.status())));
    }
    serde_json::from_slice(&read(answer).await?).map_err(|error| Fault::Internal(format!("envd's metrics: {error}")))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn headers_are_written_as_programs_look_for_them() {
        let (ours, mut theirs) = tokio::io::duplex(4_096);
        let mut sender = speak(Box::new(ours)).await.unwrap();
        let request = Request::get("/").header(header::HOST, "a.b").header("x-one", "1").body(Body::empty()).unwrap();
        let answer = tokio::spawn(async move { sender.send_request(request).await.unwrap().status() });
        let mut read = vec![0; 4_096];
        let length = theirs.read(&mut read).await.unwrap();
        let said = String::from_utf8(read[..length].to_vec()).unwrap();
        assert!(said.contains("\r\nHost: a.b\r\n") && said.contains("\r\nX-One: 1\r\n"), "{said}");
        theirs.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        assert_eq!(answer.await.unwrap(), StatusCode::NO_CONTENT);
    }
}
