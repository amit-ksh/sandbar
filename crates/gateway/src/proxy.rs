//! The way into a sandbox: `https://PORT-ID.DOMAIN`, or any address with the `E2b-Sandbox-Id` and `E2b-Sandbox-Port`
//! headers.
//!
//! A sandbox's network is its own and nothing outside reaches it, the gateway included. A request goes in over a
//! virtax tunnel, which the machine's own channel carries: it works for a sandbox that has no egress at all, and for a
//! server that listens on loopback alone.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Request, Response, StatusCode, Uri, Version};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use sandbar_core::SandboxId;
use sandbar_core::identity::same;
use tokio::time::{Instant, timeout};

use crate::cluster::{Fault, Io};
use crate::envd;
use crate::sandboxes::{Sandbox, Sandboxes};
use crate::tls;

const SANDBOX_ID: &str = "e2b-sandbox-id";
const SANDBOX_PORT: &str = "e2b-sandbox-port";
const TRAFFIC_TOKEN: &str = "e2b-traffic-access-token";
const DIAL: Duration = Duration::from_secs(30);
const KEPT: Duration = Duration::from_secs(30);
const MOST_KEPT: usize = 16;

/// Those that are between two neighbours and not for the far end (RFC 9110, 7.6.1).
const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// None for a name that has the form of a sandbox's and can be none's.
    pub id: Option<SandboxId>,
    pub port: u16,
}

/// Connections to envd that wait for their next request, by machine.
///
/// The SDK makes many short calls, and opening a tunnel for each costs a call to the worker and into the machine. Only
/// envd's are kept: it is known to hold a quiet connection open for long, and a server of the user's own may close
/// one at the very moment it is used again.
#[derive(Default)]
struct Kept(Mutex<HashMap<String, Vec<Quiet>>>);

/// A connection, and since when it waits.
type Quiet = (Instant, SendRequest<Body>);

impl Kept {
    fn take(&self, vm: &str) -> Option<SendRequest<Body>> {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let of = kept.get_mut(vm)?;
        while let Some((since, sender)) = of.pop() {
            if !sender.is_closed() && since.elapsed() < KEPT {
                return Some(sender);
            }
        }
        None
    }

    fn put(&self, vm: String, sender: SendRequest<Body>) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let of = kept.entry(vm).or_default();
        if of.len() < MOST_KEPT {
            of.push((Instant::now(), sender));
        }
    }

    fn tidy(&self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).retain(|_, of| {
            of.retain(|(since, sender)| !sender.is_closed() && since.elapsed() < KEPT);
            !of.is_empty()
        });
    }
}

pub struct Proxy {
    sandboxes: Arc<Sandboxes>,
    domain: String,
    kept: Arc<Kept>,
    tls: tokio_rustls::TlsConnector,
}

fn refusal(status: StatusCode, target: &Target, message: &str) -> Response<Body> {
    let body = serde_json::json!({
        "sandboxId": target.id.as_ref().map(SandboxId::as_str),
        "port": target.port,
        "code": status.as_u16(),
        "message": message,
    });
    let mut answer = Response::new(Body::from(body.to_string()));
    *answer.status_mut() = status;
    answer.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    answer
}

fn strip(headers: &mut HeaderMap) {
    // `Connection` names more of them.
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in named.iter().chain(&HOP_BY_HOP) {
        headers.remove(name);
    }
}

/// The protocol a request asks to go on in, when it asks for one.
fn upgrade(headers: &HeaderMap) -> Option<HeaderValue> {
    let asks = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|name| name.trim().eq_ignore_ascii_case("upgrade"));
    headers.get(header::UPGRADE).filter(|_| asks).cloned()
}

fn host<B>(request: &Request<B>) -> Option<&str> {
    match request.uri().authority() {
        Some(authority) => Some(authority.as_str()),
        None => request.headers().get(header::HOST)?.to_str().ok(),
    }
}

impl Proxy {
    pub fn new(sandboxes: Arc<Sandboxes>, domain: String) -> Result<Self, rustls::Error> {
        Ok(Self { sandboxes, domain, kept: Arc::default(), tls: tls::into_sandboxes()? })
    }

    /// The sandbox a request is for, or none when it is for the API.
    pub fn target<B>(&self, request: &Request<B>) -> Option<Target> {
        let by_name = host(request).and_then(|host| {
            let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
            let name = name.to_ascii_lowercase();
            let label = name.strip_suffix(&self.domain)?.strip_suffix('.')?;
            let (port, id) = label.split_once('-')?;
            Some(Target { port: port.parse().ok()?, id: id.parse().ok() })
        });
        // The name wins: a header must not lead a request to another sandbox than the one its origin names.
        by_name.or_else(|| {
            let told = |name: &str| request.headers().get(name)?.to_str().ok();
            Some(Target { id: told(SANDBOX_ID)?.parse().ok(), port: told(SANDBOX_PORT)?.parse().ok()? })
        })
    }

    pub async fn forward(
        &self,
        target: Target,
        mut request: Request<Body>,
        from: SocketAddr,
        secure: bool,
    ) -> Response<Body> {
        // The SDK reads these two texts.
        let gone = || refusal(StatusCode::BAD_GATEWAY, &target, "The sandbox was not found");
        let closed = || {
            let text = format!("The sandbox is running but port is not open: {}", target.port);
            refusal(StatusCode::BAD_GATEWAY, &target, &text)
        };
        let Some(id) = &target.id else { return gone() };
        let sandbox = match self.sandboxes.awake(id).await {
            Ok(Some(sandbox)) => sandbox,
            Ok(None) | Err(Fault::Missing(_)) => return gone(),
            Err(fault) => return refusal(StatusCode::BAD_GATEWAY, &target, &format!("it did not wake: {fault}")),
        };
        if target.port != envd::PORT && !sandbox.record.network.public() {
            let shown = request.headers().get(TRAFFIC_TOKEN).and_then(|value| value.to_str().ok()).unwrap_or_default();
            if !same(shown, &self.sandboxes.keyring().traffic_token(id)) {
                let text = "This sandbox takes traffic with its e2b-traffic-access-token header only";
                return refusal(StatusCode::FORBIDDEN, &target, text);
            }
        }
        let asked = upgrade(request.headers());
        let theirs = asked.is_some().then(|| hyper::upgrade::on(&mut request));
        if let Err(text) = self.prepare(&mut request, &sandbox, target.port, from, secure, asked) {
            return refusal(StatusCode::BAD_REQUEST, &target, text);
        }
        let mut answer = match self.send(&sandbox, target.port, request).await {
            Ok(answer) => answer,
            Err(Sent::Not(Fault::Missing(_))) => return gone(),
            Err(Sent::Not(Fault::Unavailable(why))) => {
                tracing::debug!(%id, port = target.port, why, "nothing answers in a sandbox");
                return closed();
            }
            Err(Sent::Not(fault)) => return refusal(StatusCode::BAD_GATEWAY, &target, &fault.to_string()),
            Err(Sent::Broke(error)) => {
                let text = format!("The connection to the sandbox was lost: {error}");
                return refusal(StatusCode::BAD_GATEWAY, &target, &text);
            }
        };
        if answer.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(theirs) = theirs
        {
            let ours = hyper::upgrade::on(&mut answer);
            tokio::spawn(async move {
                if let (Ok(theirs), Ok(ours)) = tokio::join!(theirs, ours) {
                    let (mut theirs, mut ours) = (TokioIo::new(theirs), TokioIo::new(ours));
                    let _ = tokio::io::copy_bidirectional(&mut theirs, &mut ours).await;
                }
            });
        } else {
            strip(answer.headers_mut());
        }
        answer.map(Body::new)
    }

    fn prepare(
        &self,
        request: &mut Request<Body>,
        sandbox: &Sandbox,
        port: u16,
        from: SocketAddr,
        secure: bool,
        asked: Option<HeaderValue>,
    ) -> Result<(), &'static str> {
        let named = host(request).unwrap_or_default().to_owned();
        let shown = match &sandbox.record.network.mask_request_host {
            Some(mask) if port != envd::PORT => mask.replace("${PORT}", &port.to_string()),
            _ => named.clone(),
        };
        let value = |text: &str| HeaderValue::from_str(text).map_err(|_| "the host cannot be written in a header");
        let headers = request.headers_mut();
        strip(headers);
        headers.remove(header::EXPECT);
        // The code in the sandbox has no business with what lets its callers in.
        headers.remove(TRAFFIC_TOKEN);
        headers.insert(header::HOST, value(&shown)?);
        headers.insert("x-forwarded-host", value(&named)?);
        headers.insert("x-forwarded-proto", HeaderValue::from_static(if secure { "https" } else { "http" }));
        headers.insert("x-forwarded-for", value(&from.ip().to_canonical().to_string())?);
        if let Some(asked) = asked {
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(header::UPGRADE, asked);
        }
        let path = request.uri().path_and_query().map_or("/", |path| path.as_str());
        *request.uri_mut() = path.parse::<Uri>().map_err(|_| "the path cannot be read")?;
        *request.version_mut() = Version::HTTP_11;
        Ok(())
    }

    async fn send(&self, sandbox: &Sandbox, port: u16, mut request: Request<Body>) -> Result<Response<Incoming>, Sent> {
        let vm = &sandbox.vm.id;
        if port == envd::PORT {
            while let Some(mut sender) = self.kept.take(vm) {
                match sender.try_send_request(request).await {
                    Ok(answer) => {
                        self.keep(vm.clone(), sender);
                        return Ok(answer);
                    }
                    // Nothing of it was sent, so it is as good as new.
                    Err(mut error) => match error.take_message() {
                        Some(unsent) => request = unsent,
                        None => return Err(Sent::Broke(error.into_error())),
                    },
                }
            }
        }
        let dialed = timeout(DIAL, self.sandboxes.dial(sandbox, port)).await;
        let mut io = dialed
            .map_err(|_| Sent::Not(Fault::Unavailable("it did not answer in time".to_owned())))?
            .map_err(Sent::Not)?;
        if sandbox.record.network.https(port) {
            let name =
                ServerName::try_from("localhost").map_err(|error| Sent::Not(Fault::Internal(error.to_string())))?;
            let stream = timeout(DIAL, self.tls.connect(name, io))
                .await
                .map_err(|_| Sent::Not(Fault::Unavailable("no TLS in time".to_owned())))?
                .map_err(|error| Sent::Not(Fault::Unavailable(format!("no TLS: {error}"))))?;
            io = Box::new(stream) as Box<dyn Io>;
        }
        let mut sender = envd::speak(io).await.map_err(Sent::Broke)?;
        let answer = sender.send_request(request).await.map_err(Sent::Broke)?;
        if port == envd::PORT {
            self.keep(vm.clone(), sender);
        }
        Ok(answer)
    }

    /// Puts a connection by once the answer on it has been read to its end.
    fn keep(&self, vm: String, mut sender: SendRequest<Body>) {
        let kept = Arc::clone(&self.kept);
        tokio::spawn(async move {
            if sender.ready().await.is_ok() {
                kept.put(vm, sender);
            }
        });
    }

    /// Lets go of connections nobody came back for, for as long as this is polled.
    pub async fn tidy(self: Arc<Self>) {
        loop {
            tokio::time::sleep(KEPT / 3).await;
            self.kept.tidy();
        }
    }
}

enum Sent {
    Not(Fault),
    Broke(hyper::Error),
}
