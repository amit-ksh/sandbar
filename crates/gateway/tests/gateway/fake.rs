//! A cluster in memory. Its machines run a stand-in for envd that guards its token as envd does, and what the metadata
//! service would say of a machine it reads from the machine's labels, as the metadata service does. Its shell knows a
//! few words, which are at [`shell`].

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures_util::StreamExt;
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

/// What envd has in its memory, which a point copies and a cold boot loses, and on its disk, which stays.
#[derive(Clone, Debug, Default)]
pub struct Envd {
    pub token: Option<String>,
    /// What it was told to turn, each time.
    pub turns: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub greeted: u32,
    pub user: String,
    pub workdir: Option<String>,
    /// A command `serve` runs.
    pub serves: bool,
    /// Whom each command of a template ran as, where, and what it was.
    pub ran: Vec<String>,
    pub disk: BTreeMap<String, Vec<u8>>,
}

impl Envd {
    fn booted(self) -> Self {
        Self { disk: self.disk, ..Self::default() }
    }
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
    booted: u32,
    /// Calls that fail the next time they are made.
    broken: Vec<&'static str>,
    /// Machines nothing answers in.
    hung: Vec<String>,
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

    /// How many machines booted from an image.
    pub fn booted(&self) -> u32 {
        self.state().booted
    }

    pub fn points_of(&self, owner: &str) -> Vec<Point> {
        let state = self.state();
        let points = state.points.values().map(|(point, _)| point.clone());
        points.filter(|point| point.labels[OWNER] == owner).collect()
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

    /// A machine comes that a gateway asked for before it was killed.
    pub fn arrives(&self, labels: Labels) -> String {
        self.add(labels, Egress::Everything, Envd::default(), (2, 512)).id
    }

    /// Nothing in a machine answers from here on.
    pub fn hang(&self, vm: &str) {
        self.state().hung.push(vm.to_owned());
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

    async fn vm(&self, vm: &str) -> Result<Vm, Fault> {
        self.with(vm, |machine| machine.vm.clone())
    }

    async fn points(&self) -> Result<Vec<Point>, Fault> {
        Ok(self.state().points.values().map(|(point, _)| point.clone()).collect())
    }

    async fn spawn(&self, spawn: Spawn) -> Result<Vm, Fault> {
        self.check("spawn")?;
        if self.check("the point").is_err() {
            // Another build takes its place between the look for it and this.
            let mut state = self.state();
            let (mut point, envd) = state.points.remove(&spawn.point).unwrap();
            point.id = format!("{}_again", point.id);
            state.points.insert(point.id.clone(), (point, envd));
        }
        let (point, envd) = {
            let state = self.state();
            state.points.get(&spawn.point).cloned().ok_or_else(|| Fault::Missing("no such point".to_owned()))?
        };
        tokio::time::sleep(Duration::from_millis(5)).await;
        let envd = if spawn.cold { envd.booted() } else { envd };
        let size = spawn.size.unwrap_or((point.cpus, point.memory_mb));
        Ok(self.add(spawn.labels, spawn.egress, envd, size))
    }

    async fn boot(&self, build: Build, labels: &Labels) -> Result<Vm, Fault> {
        self.check("boot")?;
        self.state().booted += 1;
        Ok(self.add(labels.clone(), Egress::Everything, Envd::default(), (build.cpus, build.memory_mb)))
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
                let mut envd = machine.envd.lock().unwrap();
                *envd = std::mem::take(&mut *envd).booted();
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

    async fn relabel(&self, point: &str, labels: &Labels) -> Result<(), Fault> {
        let mut state = self.state();
        let (point, _) = state.points.get_mut(point).ok_or_else(|| Fault::Missing("no such point".to_owned()))?;
        point.labels = labels.clone();
        Ok(())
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
        if self.state().hung.iter().any(|hung| hung == vm) {
            std::future::pending::<()>().await;
        }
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
            envd.env = env.iter().map(|(key, value)| (key.clone(), value.as_str().unwrap().to_owned())).collect();
        }
        if let Some(user) = body["defaultUser"].as_str() {
            user.clone_into(&mut envd.user);
        }
        if let Some(workdir) = body["defaultWorkdir"].as_str() {
            envd.workdir = Some(workdir.to_owned());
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
        "/envs" => {
            let mut env = now.env;
            env.insert("E2B_SANDBOX_ID".to_owned(), "its own".to_owned());
            plain(StatusCode::OK, json!(env).to_string())
        }
        "/files" => files(envd, request).await,
        "/process.Process/Start" => process(envd, request).await,
        "/env" => plain(StatusCode::OK, json!(now.env).to_string()),
        "/metrics" => {
            let ts = clock::now() / 1000;
            plain(StatusCode::OK, json!({ "ts": ts, "cpu_count": 2, "disk_total": 10_737_418_240_u64 }).to_string())
        }
        _ => plain(StatusCode::NOT_FOUND, ""),
    }
}

async fn files(envd: &Mutex<Envd>, request: Request<Incoming>) -> Response<Body> {
    let query = request.uri().query().unwrap().to_owned();
    let path = query.split('&').find_map(|pair| pair.strip_prefix("path=")).unwrap();
    let path = percent_encoding::percent_decode_str(path).decode_utf8().unwrap().into_owned();
    if request.method() == "GET" {
        return match envd.lock().unwrap().disk.get(&path) {
            Some(content) => plain(StatusCode::OK, content.clone()),
            None => plain(StatusCode::NOT_FOUND, ""),
        };
    }
    let said: usize = request.headers()["content-length"].to_str().unwrap().parse().unwrap();
    let content = request.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(content.len(), said);
    envd.lock().unwrap().disk.insert(path, content.to_vec());
    plain(StatusCode::OK, "[]")
}

/// `echo WORDS`, `exit CODE`, `slow` which takes most of a second, `serve` which never ends, `ready` which succeeds once
/// that runs, and of the steps' own scripts what they answer. Everything else succeeds and says nothing.
async fn shell(envd: &Mutex<Envd>, text: &str, env: &BTreeMap<String, String>) -> (String, i32) {
    let of = |name: &str| env.get(name).cloned().unwrap_or_default();
    if let Some(quoted) = text.strip_prefix("printf '%s' ") {
        let mut filled = quoted.trim_matches('"').to_owned();
        for (name, value) in env {
            filled = filled.replace(&format!("${name}"), value);
        }
        return (filled, 0);
    }
    if text.contains("cd \"$to\" && pwd") {
        let to = of("SANDBAR_TO");
        let at = if of("SANDBAR_AT").is_empty() { "/home/user".to_owned() } else { of("SANDBAR_AT") };
        return (if to.starts_with('/') { format!("{to}\n") } else { format!("a profile speaks\n{at}/{to}\n") }, 0);
    }
    if text.contains("tar -xf") {
        let mut envd = envd.lock().unwrap();
        let archive = envd.disk.remove(&format!("/tmp/{}.tar", of("SANDBAR_FILES"))).unwrap();
        let place =
            format!("{} {} {} {}", of("SANDBAR_FROM"), of("SANDBAR_TO"), of("SANDBAR_OWNER"), of("SANDBAR_MODE"));
        envd.disk.insert(place.trim_end().to_owned(), archive);
        return (String::new(), 0);
    }
    if text.ends_with(" turns \"$SANDBAR_TURNS\"") {
        envd.lock().unwrap().turns.push(of("SANDBAR_TURNS"));
        return (String::new(), 0);
    }
    match text.split_once(' ') {
        Some(("echo", words)) => (format!("{words}\n"), 0),
        Some(("exit", code)) => (String::new(), code.parse().unwrap()),
        None if text == "slow" => {
            tokio::time::sleep(Duration::from_millis(750)).await;
            (String::new(), 0)
        }
        None if text == "ready" => (String::new(), i32::from(!envd.lock().unwrap().serves)),
        _ => (String::new(), 0),
    }
}

/// `process.Process/Start`, in Connect's framing.
async fn process(envd: &Mutex<Envd>, request: Request<Incoming>) -> Response<Body> {
    let basic = request.headers()["authorization"].to_str().unwrap().strip_prefix("Basic ").unwrap().to_owned();
    let user = String::from_utf8(STANDARD.decode(basic).unwrap()).unwrap().trim_end_matches(':').to_owned();
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let asked: Value = serde_json::from_slice(&body[5..]).unwrap();
    let process = &asked["process"];
    let text = process["args"][2].as_str().unwrap().to_owned();
    let env: BTreeMap<String, String> = serde_json::from_value(process["envs"].clone()).unwrap();
    let at = process["cwd"].as_str().unwrap_or("~").to_owned();
    if !text.contains("SANDBAR_") && !text.starts_with("printf") {
        envd.lock().unwrap().ran.push(format!("{user} {at} {text}"));
    }
    let framed = |flags: u8, message: Value| {
        let text = message.to_string();
        let mut frame = vec![flags];
        frame.extend(u32::try_from(text.len()).unwrap().to_be_bytes());
        frame.extend(text.as_bytes());
        frame
    };
    let mut frames = vec![framed(0, json!({ "event": { "start": { "pid": 7 } } }))];
    if text == "serve" {
        envd.lock().unwrap().serves = true;
        let first = frames.remove(0);
        let forever = futures_util::stream::once(async { Ok::<_, Infallible>(first) });
        return plain(StatusCode::OK, Body::from_stream(forever.chain(futures_util::stream::pending())));
    }
    let (said, code) = shell(envd, &text, &env).await;
    if !said.is_empty() {
        frames.push(framed(0, json!({ "event": { "data": { "stdout": STANDARD.encode(said) } } })));
    }
    // As JSON has it: what is zero is left out.
    let end = if code == 0 {
        json!({ "status": "exit status 0" })
    } else {
        json!({ "exitCode": code, "status": format!("exit status {code}") })
    };
    frames.push(framed(0, json!({ "event": { "end": end } })));
    frames.push(framed(2, json!({})));
    plain(StatusCode::OK, frames.concat())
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
