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
const ONE_TRY: Duration = Duration::from_secs(5);
const BETWEEN_TRIES: Duration = Duration::from_millis(10);

/// Speaks HTTP/1.1 over a connection into a machine.
pub async fn speak(io: Box<dyn Io>) -> Result<SendRequest<Body>, hyper::Error> {
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "a connection into a sandbox ended");
        }
    });
    Ok(sender)
}

async fn ask(
    cluster: &dyn Cluster,
    vm: &str,
    request: Request<Body>,
) -> Result<axum::http::Response<hyper::body::Incoming>, Fault> {
    let away = |error: hyper::Error| Fault::Unavailable(format!("envd did not answer: {error}"));
    let io = cluster.dial(vm, &To::Loopback, PORT).await?;
    speak(io).await.map_err(away)?.send_request(request).await.map_err(away)
}

/// What envd is told each time a sandbox starts, wakes or is forked.
#[derive(Debug, Default)]
pub struct Greeting<'a> {
    pub token: Option<&'a str>,
    pub env: Option<&'a BTreeMap<String, String>>,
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
            "defaultUser": "user",
            // The tunnel reaches a loopback by itself. envd would need a socat in the image.
            "exposeLocalhostPorts": false,
            "timestamp": clock::text(clock::now()),
        });
        if let Some(token) = greeting.token {
            body["accessToken"] = token.into();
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
        let fault = match timeout(ONE_TRY, ask(cluster, vm, request)).await {
            Ok(Ok(answer)) if answer.status() == StatusCode::NO_CONTENT => {
                let version = answer.headers().get(VERSION).and_then(|value| value.to_str().ok());
                return Ok(version.unwrap_or("0.0.0").to_owned());
            }
            Ok(Ok(answer)) => Fault::Internal(format!("envd refused its identity: {}", answer.status())),
            Ok(Err(fault @ Fault::Missing(_))) => return Err(fault),
            Ok(Err(fault)) => fault,
            Err(_) => Fault::Unavailable("envd did not answer in time".to_owned()),
        };
        if Instant::now() >= until {
            return Err(fault);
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

pub async fn metrics(cluster: &dyn Cluster, vm: &str, token: &str) -> Result<Metrics, Fault> {
    let request = Request::get("/metrics")
        .header(header::HOST, "localhost")
        .header("x-access-token", token)
        .body(Body::empty())
        .map_err(|error| Fault::Internal(error.to_string()))?;
    let answer = timeout(ONE_TRY, ask(cluster, vm, request))
        .await
        .map_err(|_| Fault::Unavailable("envd did not answer in time".to_owned()))??;
    if answer.status() != StatusCode::OK {
        return Err(Fault::Unavailable(format!("envd gave no metrics: {}", answer.status())));
    }
    let body = Limited::new(answer.into_body(), 65_536)
        .collect()
        .await
        .map_err(|error| Fault::Unavailable(error.to_string()))?
        .to_bytes();
    serde_json::from_slice(&body).map_err(|error| Fault::Internal(format!("envd's metrics: {error}")))
}
