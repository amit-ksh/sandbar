//! A cluster in memory. Its machines run a stand-in for envd that guards its token as envd does, and what the metadata
//! service would say of a machine it reads from the machine's labels, as the metadata service does.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use sandbar_core::identity::token_hash;
use sandbar_core::record::{ID, OWNER, TOKEN_HASH};
use sandbar_core::{Egress, Labels};
use sandbar_gateway::clock;
use sandbar_gateway::cluster::{Build, Cluster, Fault, Io, Phase, Point, Spawn, To, Vm};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

pub const EVERYWHERE: u16 = 8080;
pub const LOOPBACK_ONLY: u16 = 8081;
pub const HTTPS: u16 = 8443;

/// The memory of envd, which a point copies and a cold boot loses.
#[derive(Clone, Debug, Default)]
pub struct Envd {
    pub token: Option<String>,
    pub env: BTreeMap<String, String>,
    pub greeted: u32,
}

struct Machine {
    vm: Vm,
    envd: Arc<Mutex<Envd>>,
    /// Dropped when the machine lets go of its worker, which cuts what is connected to it.
    runs: Option<watch::Sender<()>>,
}

#[derive(Default)]
struct State {
    next: u64,
    machines: HashMap<String, Machine>,
    points: HashMap<String, (Point, Envd)>,
    dialed: u32,
    /// Calls that fail the next time they are made.
    broken: Vec<&'static str>,
}

#[derive(Default)]
pub struct Fake(Mutex<State>);

impl Fake {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    pub fn breaks(&self, call: &'static str) {
        self.state().broken.push(call);
    }

    fn check(&self, call: &str) -> Result<(), Fault> {
        let mut state = self.state();
        match state.broken.iter().position(|broken| *broken == call) {
            Some(at) => {
                state.broken.remove(at);
                Err(Fault::Unavailable(format!("{call} is broken")))
            }
            None => Ok(()),
        }
    }

    pub fn dialed(&self) -> u32 {
        self.state().dialed
    }

    pub fn machines(&self) -> Vec<Vm> {
        self.state().machines.values().map(|machine| machine.vm.clone()).collect()
    }

    pub fn machine_of(&self, sandbox: &str) -> Option<Vm> {
        self.machines().into_iter().find(|vm| vm.labels.get(ID).is_some_and(|id| id == sandbox))
    }

    pub fn envd_of(&self, sandbox: &str) -> Envd {
        let vm = self.machine_of(sandbox).unwrap();
        self.state().machines[&vm.id].envd.lock().unwrap().clone()
    }

    pub fn point_count(&self) -> usize {
        self.state().points.len()
    }

    /// Somebody else removes a machine.
    pub fn lose(&self, vm: &str) {
        self.state().machines.remove(vm);
    }

    fn add(&self, labels: Labels, egress: Egress, envd: Envd, size: (u32, u64)) -> Vm {
        let mut state = self.state();
        state.next += 1;
        let vm = Vm {
            id: format!("mch_{}", state.next),
            labels,
            phase: Phase::Running,
            cpus: size.0,
            memory_mb: size.1,
            address: Some(format!("10.64.0.{}", state.next)),
            egress,
        };
        let machine = Machine { vm: vm.clone(), envd: Arc::new(Mutex::new(envd)), runs: Some(watch::channel(()).0) };
        state.machines.insert(vm.id.clone(), machine);
        vm
    }

    fn with<T>(&self, vm: &str, change: impl FnOnce(&mut Machine) -> T) -> Result<T, Fault> {
        let mut state = self.state();
        state.machines.get_mut(vm).map(change).ok_or_else(|| Fault::Missing("no such machine".to_owned()))
    }
}

#[async_trait]
impl Cluster for Fake {
    async fn vms(&self) -> Result<Vec<Vm>, Fault> {
        self.check("vms")?;
        Ok(self
            .machines()
            .into_iter()
            .filter(|vm| vm.labels.get(OWNER).is_some_and(|owner| owner == "sandbox"))
            .collect())
    }

    async fn points(&self) -> Result<Vec<Point>, Fault> {
        Ok(self.state().points.values().map(|(point, _)| point.clone()).collect())
    }

    async fn spawn(&self, spawn: Spawn) -> Result<Vm, Fault> {
        self.check("spawn")?;
        let (point, envd) = {
            let state = self.state();
            state.points.get(&spawn.point).cloned().ok_or_else(|| Fault::Missing("no such point".to_owned()))?
        };
        tokio::time::sleep(Duration::from_millis(5)).await;
        let envd = if spawn.cold { Envd::default() } else { envd };
        Ok(self.add(spawn.labels, spawn.egress, envd, (point.cpus, point.memory_mb)))
    }

    async fn boot(&self, build: Build) -> Result<Vm, Fault> {
        let labels = Labels::from([(OWNER.to_owned(), "builder".to_owned())]);
        Ok(self.add(labels, Egress::Everything, Envd::default(), (build.cpus, build.memory_mb)))
    }

    async fn label(&self, vm: &str, labels: &Labels) -> Result<(), Fault> {
        self.check("label")?;
        self.with(vm, |machine| machine.vm.labels = labels.clone())
    }

    async fn egress(&self, vm: &str, egress: &Egress) -> Result<(), Fault> {
        self.with(vm, |machine| machine.vm.egress = egress.clone())
    }

    async fn suspend(&self, vm: &str, memory: bool) -> Result<(), Fault> {
        self.check("suspend")?;
        self.with(vm, |machine| {
            machine.runs = None;
            machine.vm.phase = if memory { Phase::Asleep } else { Phase::Off };
            if !memory {
                *machine.envd.lock().unwrap() = Envd::default();
            }
        })
    }

    async fn resume(&self, vm: &str) -> Result<Vm, Fault> {
        self.check("resume")?;
        self.with(vm, |machine| {
            machine.runs = Some(watch::channel(()).0);
            machine.vm.phase = Phase::Running;
            machine.vm.clone()
        })
    }

    async fn capture(&self, vm: &str, labels: &Labels) -> Result<String, Fault> {
        self.check("capture")?;
        let (now, envd) = self.with(vm, |machine| (machine.vm.clone(), machine.envd.lock().unwrap().clone()))?;
        let mut state = self.state();
        state.next += 1;
        let id = format!("pnt_{}", state.next);
        let point = Point {
            id: id.clone(),
            labels: labels.clone(),
            cpus: now.cpus,
            memory_mb: now.memory_mb,
            made: clock::now() + state.next,
        };
        state.points.insert(id.clone(), (point, envd));
        Ok(id)
    }

    async fn forget(&self, point: &str) -> Result<(), Fault> {
        self.state().points.remove(point).map(drop).ok_or_else(|| Fault::Missing("no such point".to_owned()))
    }

    async fn destroy(&self, vm: &str) -> Result<(), Fault> {
        self.check("destroy")?;
        self.state().machines.remove(vm);
        Ok(())
    }

    async fn dial(&self, vm: &str, to: &To, port: u16) -> Result<Box<dyn Io>, Fault> {
        self.check("dial")?;
        self.state().dialed += 1;
        let (now, envd, runs) = self.with(vm, |machine| {
            (machine.vm.clone(), machine.envd.clone(), machine.runs.as_ref().map(watch::Sender::subscribe))
        })?;
        let mut runs = runs.ok_or_else(|| Fault::Conflict("the machine does not run".to_owned()))?;
        let listens = match to {
            To::Loopback => [49_983, EVERYWHERE, LOOPBACK_ONLY, HTTPS].contains(&port),
            To::Address(_) => [49_983, EVERYWHERE, HTTPS].contains(&port),
        };
        if !listens {
            return Err(Fault::Unavailable("nothing listens there inside the machine".to_owned()));
        }
        let (near, far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let serve = async {
                let service = service_fn(|request| answer(now.labels.clone(), envd.clone(), port, request));
                if port == HTTPS {
                    let stream = certificate().accept(far).await.unwrap();
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                } else {
                    let server = hyper::server::conn::http1::Builder::new();
                    let _ = server.serve_connection(TokioIo::new(far), service).with_upgrades().await;
                }
            };
            tokio::select! {
                () = serve => {}
                _ = runs.changed() => {}
            }
        });
        Ok(Box::new(near))
    }

    async fn sweep(&self) -> Result<usize, Fault> {
        Ok(0)
    }
}

fn certificate() -> tokio_rustls::TlsAcceptor {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(sandbar_gateway::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

fn plain(status: StatusCode, body: impl Into<Body>) -> Response<Body> {
    let mut answer = Response::new(body.into());
    *answer.status_mut() = status;
    answer
}

async fn answer(
    labels: Labels,
    envd: Arc<Mutex<Envd>>,
    port: u16,
    request: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    Ok(if port == 49_983 { as_envd(&labels, &envd, request).await } else { as_server(port, request).await })
}

/// `validateInitAccessToken` and the middleware of envd 0.14.0, in short.
async fn as_envd(labels: &Labels, envd: &Mutex<Envd>, request: Request<Incoming>) -> Response<Body> {
    let path = request.uri().path().to_owned();
    if path == "/init" {
        let body: Value = serde_json::from_slice(&request.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let given = body["accessToken"].as_str().map(str::to_owned);
        let hash = labels.get(TOKEN_HASH).filter(|hash| !hash.is_empty());
        let mut envd = envd.lock().unwrap();
        let known = given.is_some() && given == envd.token;
        let vouched = given.as_deref().zip(hash).is_some_and(|(given, hash)| token_hash(given) == *hash);
        if !(known || vouched || (envd.token.is_none() && hash.is_none())) {
            return plain(StatusCode::UNAUTHORIZED, "");
        }
        envd.token = given.or_else(|| envd.token.clone());
        envd.greeted += 1;
        if let Some(env) = body["envVars"].as_object() {
            envd.env.extend(env.iter().map(|(key, value)| (key.clone(), value.as_str().unwrap().to_owned())));
        }
        let mut answer = plain(StatusCode::NO_CONTENT, "");
        answer.headers_mut().insert("x-envd-version", "0.14.0".parse().unwrap());
        return answer;
    }
    let now = envd.lock().unwrap().clone();
    let shown = request.headers().get("x-access-token").map(|value| value.to_str().unwrap().to_owned());
    if path != "/health" && now.token.is_some() && shown != now.token {
        return plain(StatusCode::UNAUTHORIZED, "");
    }
    match path.as_str() {
        "/health" => plain(StatusCode::NO_CONTENT, ""),
        "/env" => plain(StatusCode::OK, json!(now.env).to_string()),
        "/metrics" => {
            let ts = clock::now() / 1000;
            plain(StatusCode::OK, json!({ "ts": ts, "cpu_count": 2, "disk_total": 10_737_418_240_u64 }).to_string())
        }
        _ => plain(StatusCode::NOT_FOUND, ""),
    }
}

/// A server of the user's: it says what it was asked, sends slowly, or goes on in a protocol of its own.
async fn as_server(port: u16, mut request: Request<Incoming>) -> Response<Body> {
    match request.uri().path() {
        "/upgrade" => {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let mut io = TokioIo::new(upgrade.await.unwrap());
                let mut word = [0; 4];
                io.read_exact(&mut word).await.unwrap();
                word.reverse();
                io.write_all(&word).await.unwrap();
            });
            let mut answer = plain(StatusCode::SWITCHING_PROTOCOLS, "");
            answer.headers_mut().insert("connection", "upgrade".parse().unwrap());
            answer.headers_mut().insert("upgrade", request.headers()["upgrade"].clone());
            answer
        }
        "/slow" => {
            let (sender, receiver) = tokio::sync::mpsc::channel(1);
            tokio::spawn(async move {
                for word in ["one", "two", "three"] {
                    let _ = sender.send(Ok::<_, Infallible>(word)).await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            });
            plain(StatusCode::OK, Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(receiver)))
        }
        _ => {
            let headers: BTreeMap<String, String> = request
                .headers()
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
                .collect();
            let (method, uri) = (request.method().to_string(), request.uri().to_string());
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let body = String::from_utf8_lossy(&body);
            let said = json!({ "port": port, "method": method, "uri": uri, "headers": headers, "body": body });
            let mut answer = plain(StatusCode::OK, said.to_string());
            answer.headers_mut().insert("keep-alive", "timeout=5".parse().unwrap());
            answer
        }
    }
}
