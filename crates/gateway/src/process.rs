//! Commands run in a machine through envd. envd speaks Connect: the answer is a stream of
//! messages, each behind a byte of flags and four of length.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;

use crate::cluster::{Cluster, Fault};
use crate::envd;

const LAST: u8 = 0b10;
const COMPRESSED: u8 = 0b1;
/// More than envd puts into one message.
const LONGEST: usize = 16 * 1024 * 1024;
/// Bash as a login shell where there is one, as E2B has it, and what there is where there is none.
const SHELL: &str = r#"if [ -x /bin/bash ]; then exec /bin/bash -l -c "$0"; fi; exec /bin/sh -l -c "$0""#;

pub struct Command<'a> {
    pub text: &'a str,
    pub user: &'a str,
    pub workdir: Option<&'a str>,
    pub env: &'a BTreeMap<String, String>,
    /// envd's own, of a sandbox. The machine a template is built in has none.
    pub token: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Output {
        text: String,
        error: bool,
    },
    /// Its exit code, and envd's words for it.
    Ended {
        code: i64,
        status: String,
    },
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Message {
    event: Told,
    error: Option<Broke>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Told {
    data: Option<Data>,
    end: Option<End>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Data {
    stdout: Option<String>,
    stderr: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct End {
    exit_code: i64,
    status: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Broke {
    code: String,
    message: String,
}

/// A command that runs. Dropping it leaves the command running: envd does not end one whose caller goes.
pub struct Running {
    body: Incoming,
    read: Vec<u8>,
}

/// Takes one message off the front, when all of it is there.
fn message(read: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>, Fault> {
    let Some((&[flags, a, b, c, d], rest)) = read.split_first_chunk::<5>() else { return Ok(None) };
    let length = u32::from_be_bytes([a, b, c, d]) as usize;
    if length > LONGEST || flags & COMPRESSED != 0 {
        return Err(Fault::Internal("envd sent a message that cannot be read".to_owned()));
    }
    if rest.len() < length {
        return Ok(None);
    }
    let message = rest[..length].to_vec();
    read.drain(..5 + length);
    Ok(Some((flags, message)))
}

pub async fn start(cluster: &dyn Cluster, vm: &str, command: &Command<'_>) -> Result<Running, Fault> {
    let mut process = json!({ "cmd": "/bin/sh", "args": ["-c", SHELL, command.text], "envs": command.env });
    if let Some(workdir) = command.workdir {
        process["cwd"] = workdir.into();
    }
    let text = json!({ "process": process, "stdin": false }).to_string();
    let length = u32::try_from(text.len()).map_err(|_| Fault::Invalid("the command is too long".to_owned()))?;
    let mut body = Vec::with_capacity(5 + text.len());
    body.push(0);
    body.extend(length.to_be_bytes());
    body.extend(text.as_bytes());
    let mut request = Request::post("/process.Process/Start")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/connect+json")
        .header("connect-protocol-version", "1")
        .header(header::AUTHORIZATION, format!("Basic {}", STANDARD.encode(format!("{}:", command.user))));
    if let Some(token) = command.token {
        request = request.header(envd::TOKEN, token);
    }
    let request = request.body(Body::from(body)).map_err(|error| Fault::Internal(error.to_string()))?;
    let answer = envd::ask(cluster, vm, request).await?;
    if answer.status() == StatusCode::OK {
        return Ok(Running { body: answer.into_body(), read: Vec::new() });
    }
    let status = answer.status();
    let why = Limited::new(answer.into_body(), 65_536).collect().await.map(http_body_util::Collected::to_bytes);
    let why = why.map(|why| String::from_utf8_lossy(&why).into_owned()).unwrap_or_default();
    Err(Fault::Internal(format!("envd did not start the command: {status} {why}")))
}

/// Runs a command to its end, which has to be a good one.
pub async fn finish(cluster: &dyn Cluster, vm: &str, command: &Command<'_>) -> Result<(), Fault> {
    let mut running = start(cluster, vm, command).await?;
    let mut said = String::new();
    loop {
        match running.next().await? {
            Event::Output { text, .. } if said.len() < 4_096 => said.push_str(&text),
            Event::Output { .. } => {}
            Event::Ended { code: 0, .. } => return Ok(()),
            Event::Ended { status, .. } => return Err(Fault::Internal(format!("{status}: {}", said.trim()))),
        }
    }
}

impl Running {
    pub async fn next(&mut self) -> Result<Event, Fault> {
        let broke = |why: String| Fault::Unavailable(format!("the command was cut off: {why}"));
        loop {
            while let Some((flags, text)) = message(&mut self.read)? {
                let told: Message = serde_json::from_slice(&text)
                    .map_err(|error| Fault::Internal(format!("envd sent what cannot be read: {error}")))?;
                if let Some(error) = told.error {
                    return Err(Fault::Invalid(format!("{}: {}", error.code, error.message)));
                }
                if let Some(end) = told.event.end {
                    return Ok(Event::Ended { code: end.exit_code, status: end.status });
                }
                if let Some(data) = told.event.data {
                    let error = data.stderr.is_some();
                    if let Some(text) = data.stdout.or(data.stderr) {
                        let bytes = STANDARD.decode(text).map_err(|error| Fault::Internal(error.to_string()))?;
                        return Ok(Event::Output { text: String::from_utf8_lossy(&bytes).into_owned(), error });
                    }
                }
                if flags & LAST != 0 {
                    return Err(broke("envd ended without its end".to_owned()));
                }
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(bytes) = frame.into_data() {
                        self.read.extend_from_slice(&bytes);
                    }
                }
                Some(Err(error)) => return Err(broke(error.to_string())),
                None => return Err(broke("the connection ended".to_owned())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_read_once_all_of_it_is_there() {
        let whole = [&[0, 0, 0, 0, 3][..], b"abc", &[2, 0, 0, 0, 2], b"{}"].concat();
        for cut in 0..whole.len() {
            let mut read = whole[..cut].to_vec();
            let mut messages = Vec::new();
            while let Some(one) = message(&mut read).unwrap() {
                messages.push(one);
            }
            read.extend(&whole[cut..]);
            while let Some(one) = message(&mut read).unwrap() {
                messages.push(one);
            }
            assert_eq!(messages, [(0, b"abc".to_vec()), (2, b"{}".to_vec())], "{cut}");
            assert!(read.is_empty());
        }
    }

    #[test]
    fn a_message_no_one_would_send_is_refused() {
        assert!(message(&mut vec![0, 255, 0, 0, 0]).is_err());
        assert!(message(&mut vec![1, 0, 0, 0, 0]).is_err());
    }
}
