//! The metadata service envd asks who it is.
//!
//! envd was written for Firecracker, whose VMM answers at 169.254.169.254 with facts the host put there. Its access
//! token rests on that: envd takes a new token over `POST /init` only when the token's hash is the one the metadata
//! service gives. This is that service for virtax, as a host service at the same address.
//!
//! It keeps nothing. A caller is known by the address its packets come from, which virtax's eBPF does not let a
//! machine forge; the worker says which machine that is, and the machine's labels say the rest.
//!
//! That is what makes a fork safe. A fork wakes with its source's memory, so its envd holds its source's token and
//! would go on taking it. But it has its own address, so it is told its own hash here, and the gateway can put a new
//! token in place of the old one before anybody else reaches it.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use sandbar_core::identity::same;
use sandbar_core::record::{ID, Labels, TEMPLATE, TOKEN_HASH};
use sha2::Sha256;

pub mod exit;

const TTL: &str = "x-metadata-token-ttl-seconds";
const TOKEN: &str = "x-metadata-token";
const LONGEST_TTL: u64 = 21_600;

/// What the worker knows of a machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub machine: String,
    pub labels: Labels,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Unknown {
    /// No machine on this worker has the address.
    Nobody,
    /// The worker did not answer; asking again may work.
    NoAnswer(String),
}

/// Asks the worker who has an address.
pub trait WhoIs: Send + Sync + 'static {
    fn who_is(&self, address: IpAddr) -> impl Future<Output = Result<Caller, Unknown>> + Send;
}

struct Service<W> {
    worker: Arc<W>,
    key: [u8; 32],
}

pub fn router<W: WhoIs>(worker: Arc<W>) -> Router {
    let service = Arc::new(Service { worker, key: rand::random() });
    Router::new()
        .route("/latest/api/token", put(session::<W>))
        .route("/", get(facts::<W>))
        .route("/sandbar/exit", get(way_out::<W>))
        .with_state(service)
}

impl<W: WhoIs> Service<W> {
    async fn caller(&self, from: SocketAddr) -> Result<Caller, Response> {
        self.worker.who_is(from.ip().to_canonical()).await.map_err(|unknown| match unknown {
            Unknown::Nobody => StatusCode::NOT_FOUND.into_response(),
            Unknown::NoAnswer(why) => {
                tracing::warn!(%from, why, "the worker did not say who called");
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
        })
    }

    /// A session token proves it was asked for by this very machine, so nothing is kept of it here, and one that a
    /// fork finds in its memory is no good to the fork.
    fn sign(&self, machine: &str, until: u64) -> String {
        let mut mac = match Hmac::<Sha256>::new_from_slice(&self.key) {
            Ok(mac) => mac,
            Err(_) => unreachable!("HMAC takes a key of any length"),
        };
        mac.update(&until.to_be_bytes());
        mac.update(machine.as_bytes());
        let sum: String = mac.finalize().into_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{until}.{sum}")
    }

    fn holds(&self, token: &str, machine: &str, now: u64) -> bool {
        token
            .split_once('.')
            .and_then(|(until, _)| until.parse::<u64>().ok())
            .is_some_and(|until| until > now && same(token, &self.sign(machine, until)))
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_secs()
}

async fn session<W: WhoIs>(
    State(service): State<Arc<Service<W>>>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ttl = headers
        .get(TTL)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok())
        .filter(|ttl| (1..=LONGEST_TTL).contains(ttl));
    let Some(ttl) = ttl else {
        return (StatusCode::BAD_REQUEST, "X-metadata-token-ttl-seconds is from 1 to 21600").into_response();
    };
    match service.caller(from).await {
        Ok(caller) => {
            let token = service.sign(&caller.machine, now() + ttl);
            ([(TTL, HeaderValue::from(ttl))], token).into_response()
        }
        Err(refused) => refused,
    }
}

async fn facts<W: WhoIs>(
    State(service): State<Arc<Service<W>>>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match service.caller(from).await {
        Ok(caller) => caller,
        Err(refused) => return refused,
    };
    let token = headers.get(TOKEN).and_then(|value| value.to_str().ok()).unwrap_or_default();
    if !service.holds(token, &caller.machine, now()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let told = |key: &str| caller.labels.get(key).map_or("", String::as_str);
    let facts = serde_json::json!({
        "instanceID": told(ID),
        "envID": told(TEMPLATE),
        // envd sends its logs to this address. There is none: virtax keeps a machine's logs.
        "address": "",
        // Empty for a machine that is no sandbox, by which envd takes no token from it.
        "accessTokenHash": told(TOKEN_HASH),
    });
    ([(header::CACHE_CONTROL, "no-store")], Json(facts)).into_response()
}

/// What the sandbox is to turn to the exit; see `sandbar_core::egress::Exit`. It takes no session: it tells a machine
/// what its own rules are, and those it finds out by trying.
async fn way_out<W: WhoIs>(
    State(service): State<Arc<Service<W>>>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
) -> Response {
    let caller = match service.caller(from).await {
        Ok(caller) => caller,
        Err(refused) => return refused,
    };
    match exit::of(&caller) {
        Ok(exit) => {
            ([(header::CACHE_CONTROL, "no-store")], exit.map(|exit| exit.text()).unwrap_or_default()).into_response()
        }
        Err(why) => (StatusCode::INTERNAL_SERVER_ERROR, why).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    struct Worker(HashMap<IpAddr, Caller>);

    impl WhoIs for Worker {
        async fn who_is(&self, address: IpAddr) -> Result<Caller, Unknown> {
            if address == IpAddr::from([10, 64, 0, 99]) {
                return Err(Unknown::NoAnswer("restarting".to_owned()));
            }
            self.0.get(&address).cloned().ok_or(Unknown::Nobody)
        }
    }

    const SOURCE: [u8; 4] = [10, 64, 0, 2];
    const FORK: [u8; 4] = [10, 64, 0, 3];

    fn service() -> Router {
        let machine = |name: &str| Caller {
            machine: format!("mch_{name}"),
            labels: Labels::from([
                (ID.to_owned(), format!("i{name}")),
                (TEMPLATE.to_owned(), "base".to_owned()),
                (TOKEN_HASH.to_owned(), format!("hash-of-{name}")),
            ]),
        };
        let mut fork = machine("fork");
        let network = r#"{"allowOut":["example.com"],"denyOut":["0.0.0.0/0"]}"#;
        fork.labels.insert("sandbar.network.00".to_owned(), network.to_owned());
        let machines = [(IpAddr::from(SOURCE), machine("source")), (IpAddr::from(FORK), fork)];
        router(Arc::new(Worker(HashMap::from(machines))))
    }

    async fn ask(service: &Router, from: [u8; 4], request: axum::http::request::Builder) -> (StatusCode, String) {
        let request = request.extension(ConnectInfo(SocketAddr::from((from, 40_000)))).body(Body::empty()).unwrap();
        let answer = service.clone().oneshot(request).await.unwrap();
        let status = answer.status();
        let body = to_bytes(answer.into_body(), 65_536).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn session_of(service: &Router, from: [u8; 4]) -> String {
        let request = Request::put("/latest/api/token").header("X-metadata-token-ttl-seconds", "60");
        let (status, token) = ask(service, from, request).await;
        assert_eq!(status, StatusCode::OK);
        token
    }

    #[tokio::test]
    async fn each_machine_is_told_of_itself() {
        let service = service();
        for (from, name) in [(SOURCE, "source"), (FORK, "fork")] {
            let token = session_of(&service, from).await;
            let request = Request::get("/").header("X-metadata-token", token).header("Accept", "application/json");
            let (status, body) = ask(&service, from, request).await;
            assert_eq!(status, StatusCode::OK);
            let facts: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(facts["instanceID"], format!("i{name}"));
            assert_eq!(facts["accessTokenHash"], format!("hash-of-{name}"));
        }
    }

    #[tokio::test]
    async fn a_session_a_fork_finds_in_its_memory_is_no_good_to_it() {
        let service = service();
        let token = session_of(&service, SOURCE).await;
        let request = Request::get("/").header("X-metadata-token", token);
        assert_eq!(ask(&service, FORK, request).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn no_session_a_made_up_one_and_an_ended_one_are_refused() {
        let service = service();
        assert_eq!(ask(&service, SOURCE, Request::get("/")).await.0, StatusCode::UNAUTHORIZED);
        for token in ["", "1.00", "99999999999.00", "."] {
            let request = Request::get("/").header("X-metadata-token", token);
            assert_eq!(ask(&service, SOURCE, request).await.0, StatusCode::UNAUTHORIZED, "{token}");
        }
        let keeps = Service { worker: Arc::new(Worker(HashMap::new())), key: [1; 32] };
        let token = keeps.sign("mch_a", 100);
        assert!(keeps.holds(&token, "mch_a", 99));
        assert!(!keeps.holds(&token, "mch_a", 100));
    }

    #[tokio::test]
    async fn a_machine_is_told_what_to_turn() {
        let service = service();
        let asking = || Request::get("/sandbar/exit");
        assert_eq!(ask(&service, SOURCE, asking()).await, (StatusCode::OK, String::new()));
        let (status, text) = ask(&service, FORK, asking()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("name example.com\nturned 0.0.0.0/0\n"), "{text}");
        assert_eq!(ask(&service, [10, 64, 0, 7], asking()).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_stranger_and_a_silent_worker_are_told_apart() {
        let service = service();
        let asking = || Request::put("/latest/api/token").header("X-metadata-token-ttl-seconds", "60");
        assert_eq!(ask(&service, [10, 64, 0, 7], asking()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(ask(&service, [10, 64, 0, 99], asking()).await.0, StatusCode::SERVICE_UNAVAILABLE);
        let endless = Request::put("/latest/api/token").header("X-metadata-token-ttl-seconds", "21601");
        assert_eq!(ask(&service, SOURCE, endless).await.0, StatusCode::BAD_REQUEST);
    }
}
