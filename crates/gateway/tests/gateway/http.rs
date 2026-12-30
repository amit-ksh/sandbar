//! E2B's API and sandboxes' URLs, over real connections.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use sandbar_core::NetworkConfig;
use sandbar_gateway::api::{self, Api};
use sandbar_gateway::proxy::Proxy;
use sandbar_gateway::sandboxes::{New, Sandboxes};
use sandbar_gateway::server::Front;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::fake::{EVERYWHERE, Fake, HTTPS, LOOPBACK_ONLY};
use super::{builder, new, ready, until};

const KEY: &str = "e2b_0000000000000000000000000000000000000000";
const DOMAIN: &str = "sandbar.test";

struct Served {
    cluster: Arc<Fake>,
    sandboxes: Arc<Sandboxes>,
    at: SocketAddr,
}

struct Told {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    text: String,
}

impl Told {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap()
    }
}

async fn served() -> Served {
    let (cluster, sandboxes) = ready().await;
    let api = Api {
        sandboxes: Arc::clone(&sandboxes),
        templates: builder(&cluster),
        domain: DOMAIN.to_owned(),
        key: KEY.to_owned(),
    };
    let proxy = Arc::new(Proxy::new(Arc::clone(&sandboxes), DOMAIN.to_owned()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(Arc::new(Front { api: api::router(Arc::new(api)), proxy }).listen(listener, None));
    Served { cluster, sandboxes, at }
}

impl Served {
    async fn send(&self, request: Request<Body>) -> axum::http::Response<hyper::body::Incoming> {
        let stream = TcpStream::connect(self.at).await.unwrap();
        let mut sender = sandbar_gateway::envd::speak(Box::new(stream)).await.unwrap();
        sender.send_request(request).await.unwrap()
    }

    async fn told(&self, request: Request<Body>) -> Told {
        let (head, body) = self.send(request).await.into_parts();
        let text = String::from_utf8(body.collect().await.unwrap().to_bytes().to_vec()).unwrap();
        Told { status: head.status, headers: head.headers, text }
    }

    async fn api(&self, method: Method, path: &str, body: Value) -> Told {
        let request =
            Request::builder().method(method).uri(path).header("host", "api.sandbar.test").header("x-api-key", KEY);
        let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
        self.told(request.body(body).unwrap()).await
    }

    async fn made(&self, body: Value) -> Value {
        let told = self.api(Method::POST, "/v2/sandboxes", body).await;
        assert_eq!(told.status, StatusCode::CREATED, "{}", told.text);
        told.json()
    }

    async fn visit(&self, id: &str, port: u16, path: &str) -> Told {
        let host = format!("{port}-{id}.{DOMAIN}");
        self.told(Request::get(path).header("host", host).body(Body::empty()).unwrap()).await
    }
}

fn id_of(sandbox: &Value) -> &str {
    sandbox["sandboxID"].as_str().unwrap()
}

#[tokio::test]
async fn the_api_is_for_those_with_the_key() {
    let served = served().await;
    let ask = async |name: &str, value: &str| {
        served
            .told(Request::get("/v2/sandboxes").header("host", "x").header(name, value).body(Body::empty()).unwrap())
            .await
    };
    for (name, value) in [("accept", "*/*"), ("x-api-key", "e2b_1"), ("authorization", KEY)] {
        let told = ask(name, value).await;
        assert_eq!(told.status, StatusCode::UNAUTHORIZED);
        assert_eq!(told.json()["code"], 401);
    }
    assert_eq!(ask("x-api-key", KEY).await.status, StatusCode::OK);
    assert_eq!(ask("authorization", &format!("Bearer {KEY}")).await.status, StatusCode::OK);
    let health = Request::get("/health").header("host", "x").body(Body::empty()).unwrap();
    assert_eq!(served.told(health).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_sandbox_from_its_making_to_its_end() {
    let served = served().await;
    let made = served.made(json!({ "templateID": "base", "metadata": { "a": "b" }, "envVars": { "X": "y" } })).await;
    let id = id_of(&made);
    assert_eq!(made["domain"], DOMAIN);
    assert_eq!(made["envdVersion"], "0.14.0");
    assert!(made.get("trafficAccessToken").is_none());

    // As the SDK calls envd.
    let token = made["envdAccessToken"].as_str().unwrap();
    let env = |token: &str| {
        let request =
            Request::get("/env").header("host", format!("49983-{id}.{DOMAIN}")).header("x-access-token", token);
        served.told(request.body(Body::empty()).unwrap())
    };
    assert_eq!(env(token).await.json(), json!({ "X": "y" }));
    assert_eq!(env("wrong").await.status, StatusCode::UNAUTHORIZED);

    let detail = served.api(Method::GET, &format!("/sandboxes/{id}"), Value::Null).await.json();
    assert_eq!(detail["state"], "running");
    assert_eq!(detail["metadata"], json!({ "a": "b" }));
    assert_eq!(detail["lifecycle"], json!({ "autoResume": false, "onTimeout": "kill" }));

    let at = |what: &str| format!("/sandboxes/{id}/{what}");
    assert_eq!(served.api(Method::POST, &at("pause"), Value::Null).await.status, StatusCode::NO_CONTENT);
    assert_eq!(served.api(Method::POST, &at("pause"), Value::Null).await.status, StatusCode::CONFLICT);
    assert_eq!(served.api(Method::POST, &at("timeout"), json!({ "timeout": 5 })).await.status, StatusCode::CONFLICT);
    for status in [StatusCode::CREATED, StatusCode::OK] {
        let told = served.api(Method::POST, &at("connect"), json!({ "timeout": 60 })).await;
        assert_eq!(told.status, status);
        assert_eq!(told.json()["envdAccessToken"], token);
    }
    assert_eq!(served.api(Method::POST, &at("resume"), Value::Null).await.status, StatusCode::CONFLICT);
    assert_eq!(
        served.api(Method::DELETE, &format!("/sandboxes/{id}"), Value::Null).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        served.api(Method::DELETE, &format!("/sandboxes/{id}"), Value::Null).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn sandboxes_are_listed_in_pages_that_miss_none() {
    let served = served().await;
    for n in 0..7 {
        served.made(json!({ "templateID": "base", "metadata": { "n": (n % 2).to_string(), "of": "a b&c" } })).await;
    }
    let mut seen = Vec::new();
    let mut next = String::new();
    loop {
        // As the SDK writes it: each name and value encoded, then the whole, then the whole again.
        let path =
            format!("/v2/sandboxes?limit=3&metadata=of%3Da%252520b%252526c&state=running%2Cpaused&nextToken={next}");
        let told = served.api(Method::GET, &path, Value::Null).await;
        assert_eq!(told.status, StatusCode::OK, "{}", told.text);
        assert_eq!(told.headers["x-total-running"], "7");
        seen.extend(told.json().as_array().unwrap().iter().map(|sandbox| id_of(sandbox).to_owned()));
        match told.headers.get("x-next-token") {
            Some(token) => next = token.to_str().unwrap().to_owned(),
            None => break,
        }
    }
    assert_eq!(seen.len(), 7);
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 7);
    let count = async |query: &str| {
        served.api(Method::GET, &format!("/v2/sandboxes?{query}"), Value::Null).await.json().as_array().unwrap().len()
    };
    assert_eq!(count("metadata=n%3D1").await, 3);
    assert_eq!(count("state=paused").await, 0);
    assert_eq!(count("template=other").await, 0);
    // What starts a server for MCP is a command of the SDK's.
    let made = served.made(json!({ "templateID": "base", "mcp": {}, "metadata": { "of": "last" } })).await;
    let detail = served.api(Method::GET, &format!("/sandboxes/{}", id_of(&made)), Value::Null).await.json();
    let started = detail["startedAt"].as_str().unwrap();
    assert_eq!(count(&format!("metadata=of%3Dlast&startedAfter={started}")).await, 1);
    assert_eq!(count("startedAfter=2100-01-01T00:00:00Z").await, 0);
    for query in ["limit=0", "limit=x", "nextToken=x", "state=lost"] {
        let told = served.api(Method::GET, &format!("/v2/sandboxes?{query}"), Value::Null).await;
        assert_eq!(told.status, StatusCode::BAD_REQUEST, "{query}");
    }
}

#[tokio::test]
async fn what_cannot_be_done_is_refused() {
    let served = served().await;
    for body in [
        json!({}),
        json!({ "templateID": "base", "volumeMounts": [{ "name": "a", "path": "/a" }] }),
        json!({ "templateID": "base", "network": { "allowOut": ["a b"], "denyOut": ["0.0.0.0/0"] } }),
        json!({ "templateID": "base", "network": { "rules": { "example.com": [] } } }),
        json!({ "templateID": "base", "autoPause": true, "autoPauseMemory": false, "autoResume": { "enabled": true } }),
        json!({ "templateID": "base", "memoryMB": 4096 }),
    ] {
        let told = served.api(Method::POST, "/v2/sandboxes", body.clone()).await;
        assert_eq!(told.status, StatusCode::BAD_REQUEST, "{body}");
        assert!(told.json()["message"].is_string());
    }
    let missing = served.api(Method::POST, "/v2/sandboxes", json!({ "templateID": "none" })).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(served.api(Method::GET, "/volumes", Value::Null).await.status, StatusCode::NOT_FOUND);
    assert_eq!(served.api(Method::GET, "/sandboxes/none", Value::Null).await.status, StatusCode::NOT_FOUND);
    assert!(served.cluster.machines().is_empty());
}

#[tokio::test]
async fn forks_snapshots_and_metrics() {
    let served = served().await;
    let made = served.made(json!({ "templateID": "base" })).await;
    let id = id_of(&made);
    let forks = served.api(Method::POST, &format!("/sandboxes/{id}/fork"), json!({ "count": 2 })).await;
    assert_eq!(forks.status, StatusCode::CREATED);
    assert_eq!(forks.json().as_array().unwrap().iter().filter(|fork| fork["sandbox"].is_object()).count(), 2);

    let snapshot = served.api(Method::POST, &format!("/sandboxes/{id}/snapshots"), json!({ "name": "mine" })).await;
    assert_eq!(snapshot.status, StatusCode::CREATED);
    assert_eq!(snapshot.json()["names"], json!(["mine:default"]));
    let listed = served.api(Method::GET, &format!("/snapshots?sandboxID={id}"), Value::Null).await.json();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    let snapshot = snapshot.json()["snapshotID"].as_str().unwrap().to_owned();
    for (name, found) in [("mine", 1), ("mine:default", 1), (&*snapshot, 1), ("mine-too", 0), ("mine:v1", 0)] {
        let listed = served.api(Method::GET, &format!("/snapshots?name={name}"), Value::Null).await.json();
        assert_eq!(listed.as_array().unwrap().len(), found, "{name}");
    }
    let path = format!("/templates/{snapshot}");
    assert_eq!(served.api(Method::DELETE, &path, Value::Null).await.status, StatusCode::NO_CONTENT);
    assert_eq!(served.api(Method::DELETE, &path, Value::Null).await.status, StatusCode::NOT_FOUND);

    let metrics =
        async |query: &str| served.api(Method::GET, &format!("/sandboxes/{id}/metrics{query}"), Value::Null).await;
    assert_eq!(metrics("").await.json()[0]["cpuCount"], 2);
    assert_eq!(metrics("?start=1&end=2").await.json(), json!([]));
}

#[tokio::test]
async fn a_port_is_reached_by_its_name() {
    let served = served().await;
    let made = served.made(json!({ "templateID": "base" })).await;
    let id = id_of(&made);
    let request = Request::post("/a/b?c=d%20e")
        .header("host", format!("{EVERYWHERE}-{}.{DOMAIN}:443", id.to_uppercase()))
        .header("connection", "x-private")
        .header("x-private", "1")
        .header("x-forwarded-for", "1.2.3.4")
        .body(Body::from("text"))
        .unwrap();
    let told = served.told(request).await;
    assert_eq!(told.status, StatusCode::OK, "{}", told.text);
    assert!(told.headers.get("keep-alive").is_none());
    let said = told.json();
    assert_eq!(
        (&said["method"], &said["uri"], &said["body"]),
        (&json!("POST"), &json!("/a/b?c=d%20e"), &json!("text"))
    );
    assert_eq!(said["headers"]["x-forwarded-for"], "127.0.0.1");
    assert_eq!(said["headers"]["x-forwarded-proto"], "http");
    assert!(said["headers"].get("x-private").is_none());

    // With headers, to any name.
    let request =
        Request::get("/").header("host", "localhost").header("e2b-sandbox-id", id).header("e2b-sandbox-port", "8080");
    assert_eq!(served.told(request.body(Body::empty()).unwrap()).await.json()["port"], 8080);
    // A header does not lead away from the sandbox the name is of.
    let request = Request::get("/").header("host", format!("9-{id}.{DOMAIN}")).header("e2b-sandbox-id", id);
    let told = served.told(request.header("e2b-sandbox-port", "8080").body(Body::empty()).unwrap()).await;
    assert_eq!(told.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn the_sdk_can_tell_a_closed_port_from_a_sandbox_that_is_gone() {
    let served = served().await;
    let made = served.made(json!({ "templateID": "base" })).await;
    let id = id_of(&made);
    let told = served.visit(id, 9, "/").await;
    assert_eq!(told.status, StatusCode::BAD_GATEWAY);
    assert!(told.json()["message"].as_str().unwrap().contains("port is not open"));
    served.api(Method::POST, &format!("/sandboxes/{id}/pause"), Value::Null).await;
    for id in [id, "iaaaaaaaaaaaaaaaaaaa", "not-an-id"] {
        let told = served.visit(id, 49_983, "/health").await;
        assert_eq!(told.status, StatusCode::BAD_GATEWAY);
        assert!(told.json()["message"].as_str().unwrap().contains("was not found"), "{id}");
    }
}

#[tokio::test]
async fn private_ports_want_the_traffic_token_and_never_see_it() {
    let served = served().await;
    let made = served.made(json!({ "templateID": "base", "network": { "allowPublicTraffic": false } })).await;
    let (id, token) = (id_of(&made), made["trafficAccessToken"].as_str().unwrap());
    let visit = |token: &str| {
        let request = Request::get("/").header("host", format!("{EVERYWHERE}-{id}.{DOMAIN}"));
        served.told(request.header("e2b-traffic-access-token", token).body(Body::empty()).unwrap())
    };
    assert_eq!(served.visit(id, EVERYWHERE, "/").await.status, StatusCode::FORBIDDEN);
    assert_eq!(visit("wrong").await.status, StatusCode::FORBIDDEN);
    let told = visit(token).await;
    assert_eq!(told.status, StatusCode::OK);
    assert!(!told.text.contains(token));
    // envd has a token of its own.
    assert_eq!(served.visit(id, 49_983, "/health").await.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn loopback_https_and_the_host_are_as_the_caller_said() {
    let served = served().await;
    let open = served.made(json!({ "templateID": "base" })).await;
    assert_eq!(served.visit(id_of(&open), LOOPBACK_ONLY, "/").await.status, StatusCode::OK);
    let network =
        json!({ "exposeLocalhostPorts": false, "httpsPorts": [HTTPS], "maskRequestHost": "app.example:${PORT}" });
    let made = served.made(json!({ "templateID": "base", "network": network })).await;
    let id = id_of(&made);
    assert_eq!(served.visit(id, LOOPBACK_ONLY, "/").await.status, StatusCode::BAD_GATEWAY);
    let told = served.visit(id, HTTPS, "/").await;
    assert_eq!(told.status, StatusCode::OK, "{}", told.text);
    assert_eq!(told.json()["headers"]["host"], format!("app.example:{HTTPS}"));
    let detail = served.api(Method::GET, &format!("/sandboxes/{id}"), Value::Null).await.json();
    assert_eq!(detail["network"], network);
}

#[tokio::test]
async fn traffic_wakes_a_sandbox_made_to_be_woken() {
    let served = served().await;
    let body = json!({ "templateID": "base", "autoPause": true, "autoResume": { "enabled": true } });
    let made = served.made(body).await;
    let id = id_of(&made);
    served.api(Method::POST, &format!("/sandboxes/{id}/pause"), Value::Null).await;
    assert_eq!(served.visit(id, EVERYWHERE, "/").await.status, StatusCode::OK);
    let detail = served.api(Method::GET, &format!("/sandboxes/{id}"), Value::Null).await.json();
    assert_eq!(detail["state"], "running");
}

#[tokio::test]
async fn an_answer_comes_as_it_is_sent() {
    let served = served().await;
    let id = served.sandboxes.create(new()).await.unwrap().record.id;
    let request = Request::get("/slow").header("host", format!("{EVERYWHERE}-{id}.{DOMAIN}"));
    let began = Instant::now();
    let mut body = served.send(request.body(Body::empty()).unwrap()).await.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(first, "one");
    assert!(began.elapsed() < Duration::from_millis(180), "it was held back");
    assert_eq!(body.collect().await.unwrap().to_bytes(), "twothree");
}

#[tokio::test]
async fn a_connection_goes_on_in_another_protocol() {
    let served = served().await;
    let id = served.sandboxes.create(new()).await.unwrap().record.id;
    let mut stream = TcpStream::connect(served.at).await.unwrap();
    let request = format!(
        "GET /upgrade HTTP/1.1\r\nhost: {EVERYWHERE}-{id}.{DOMAIN}\r\nconnection: Upgrade\r\nupgrade: own\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
    stream.write_all(b"abcd").await.unwrap();
    let mut word = [0; 4];
    stream.read_exact(&mut word).await.unwrap();
    assert_eq!(&word, b"dcba");
}

#[tokio::test]
async fn envd_is_dialed_once_for_calls_that_follow_each_other() {
    let served = served().await;
    let network = NetworkConfig::default();
    let id = served.sandboxes.create(New { network, ..new() }).await.unwrap().record.id;
    let before = served.cluster.dialed();
    for _ in 0..10 {
        assert_eq!(served.visit(id.as_str(), 49_983, "/health").await.status, StatusCode::NO_CONTENT);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(served.cluster.dialed() - before, 1);
    // A pause cuts the connection that was kept, and nobody is given it after.
    served.sandboxes.pause(&id, true).await.unwrap();
    served.sandboxes.connect(&id, 60_000).await.unwrap();
    assert_eq!(served.visit(id.as_str(), 49_983, "/health").await.status, StatusCode::NO_CONTENT);
}

/// What E2B's SDK sends for `Template().from_image(..).copy(..).run_cmd(..)`, in its order.
#[tokio::test]
async fn a_template_is_built_as_the_sdk_asks() {
    let served = served().await;
    let asked =
        served.api(Method::POST, "/v3/templates", json!({ "name": "mine:v1", "cpuCount": 1, "memoryMB": 1024 }));
    let asked = asked.await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.text);
    let asked = asked.json();
    assert_eq!(asked["tags"], json!(["v1"]));
    let (template, build) = (asked["templateID"].as_str().unwrap(), asked["buildID"].as_str().unwrap());

    let hash = "0123456789abcdef".repeat(4);
    let link = served.api(Method::GET, &format!("/templates/{template}/files/{hash}"), Value::Null).await;
    assert_eq!((link.status, &link.json()["present"]), (StatusCode::CREATED, &json!(false)));
    let url = link.json()["url"].as_str().unwrap().to_owned();
    let path = url.strip_prefix("http://api.sandbar.test").unwrap();
    // It is sent without the key, so the address alone has to do, and no other will.
    let send = async |path: &str| {
        let request = Request::put(path).header("host", "api.sandbar.test").body(Body::from("an archive")).unwrap();
        served.told(request).await.status
    };
    assert_eq!(send(&path.replace("0123", "1123")).await, StatusCode::BAD_REQUEST);
    assert_eq!(send(&path.replace("until=", "until=1")).await, StatusCode::BAD_REQUEST);
    assert_eq!(send(path).await, StatusCode::OK);
    let link = served.api(Method::GET, &format!("/templates/{template}/files/{hash}"), Value::Null).await;
    assert_eq!(link.json()["present"], true);

    let status = format!("/templates/{template}/builds/{build}/status");
    assert_eq!(served.api(Method::GET, &status, Value::Null).await.json()["status"], "waiting");
    let recipe = json!({
        "fromImage": "ubuntu:22.04",
        "steps": [
            { "type": "COPY", "args": ["folder/*", "folder", "", "755"], "filesHash": hash, "force": false },
            { "type": "RUN", "args": ["echo hello", ""] },
        ],
        "startCmd": "serve",
        "readyCmd": "ready",
        "force": true,
    });
    let start = format!("/v2/templates/{template}/builds/{build}");
    assert_eq!(served.api(Method::POST, &start, recipe.clone()).await.status, StatusCode::ACCEPTED);
    assert_eq!(served.api(Method::POST, &start, recipe).await.status, StatusCode::CONFLICT);
    let mut done = Value::Null;
    for _ in 0..400 {
        done = served.api(Method::GET, &status, Value::Null).await.json();
        if done["status"] != "building" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(done["status"], "ready", "{done}");
    let entries = done["logEntries"].as_array().unwrap();
    assert!(entries.iter().any(|entry| entry["message"] == "hello" && entry["step"] == "2"), "{done}");
    let rest = served.api(Method::GET, &format!("{status}?logsOffset={}", entries.len() - 1), Value::Null).await;
    assert_eq!(rest.json()["logEntries"], json!([entries.last().unwrap()]));

    let made = served.made(json!({ "templateID": "mine:v1" })).await;
    assert_eq!((&made["cpuCount"], &made["memoryMB"]), (&json!(1), &json!(1024)));
    let envd = served.cluster.envd_of(id_of(&made));
    assert_eq!(envd.disk["folder folder user:user 755"], b"an archive");
    assert!(envd.serves);
    let missing = served.api(Method::POST, "/v2/sandboxes", json!({ "templateID": "mine" })).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "nothing of it has the default tag");
}

#[tokio::test]
async fn templates_are_listed_and_tagged() {
    let served = served().await;
    let list = served.api(Method::GET, "/v2/templates?limit=1", Value::Null).await;
    let listed = &list.json()[0];
    let (template, build) = (listed["templateID"].as_str().unwrap(), listed["buildID"].clone());
    assert_eq!((&listed["names"], &listed["buildCount"]), (&json!(["base"]), &json!(1)));
    for (alias, status) in [("base", 200), ("base:default", 200), ("base:v9", 404), ("none", 404)] {
        let told = served.api(Method::GET, &format!("/templates/aliases/{alias}"), Value::Null).await;
        assert_eq!(told.status.as_u16(), status, "{alias}");
    }
    let assign = |target: &str, tags: Value| {
        let body = json!({ "target": target, "tags": tags });
        served.api(Method::POST, "/templates/tags", body)
    };
    let told = assign("base:default", json!(["stable", "base:latest"])).await;
    assert_eq!(told.status, StatusCode::CREATED);
    assert_eq!(told.json(), json!({ "buildID": build, "tags": ["stable", "latest"] }));
    for (target, tag) in [("base", ":x"), ("base", "base:"), ("base", "other:x"), ("base", "a b")] {
        assert_eq!(assign(target, json!([tag])).await.status, StatusCode::BAD_REQUEST, "{tag}");
    }
    assert_eq!(assign("none", json!(["x"])).await.status, StatusCode::NOT_FOUND);
    let removed = served.api(Method::DELETE, "/templates/tags", json!({ "name": "base", "tags": ["stable"] })).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let tags = served.api(Method::GET, &format!("/templates/{template}/tags"), Value::Null).await.json();
    let tags: Vec<&str> = tags.as_array().unwrap().iter().map(|tag| tag["tag"].as_str().unwrap()).collect();
    assert_eq!(tags, ["default", "latest"]);
    let detail = served.api(Method::GET, &format!("/templates/{template}"), Value::Null).await.json();
    assert_eq!(detail["builds"][0]["buildID"], build);
    assert_eq!(served.api(Method::DELETE, "/templates/base", Value::Null).await.status, StatusCode::NO_CONTENT);
    until("it is gone", || served.cluster.points_of("template").is_empty()).await;
}
