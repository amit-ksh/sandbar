//! E2B's control API, as its `openapi.yml` has it. What is asked for and cannot be done is refused, never left out in
//! silence.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_util::future::join_all;
use percent_encoding::percent_decode_str;
use sandbar_core::identity::{fingerprint, same};
use sandbar_core::record::{ALIAS, DISK, ENVD, ID, TEMPLATE};
use sandbar_core::{NetworkConfig, OnTimeout, SandboxId};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::clock;
use crate::cluster::{Build, Fault, Phase, Point};
use crate::envd::Metrics;
use crate::sandboxes::{New, Once, Sandbox, Sandboxes, told};

const MOST_LISTED: usize = 100;
const MOST_FORKS: usize = 100;

pub struct Api {
    pub sandboxes: Arc<Sandboxes>,
    pub domain: String,
    pub key: String,
}

type Shared = State<Arc<Api>>;

pub struct Failure {
    status: StatusCode,
    code: Option<&'static str>,
    message: String,
}

fn refused(message: impl Into<String>) -> Failure {
    Failure { status: StatusCode::BAD_REQUEST, code: None, message: message.into() }
}

impl From<Fault> for Failure {
    fn from(fault: Fault) -> Self {
        let (status, code) = match &fault {
            Fault::Invalid(_) => (StatusCode::BAD_REQUEST, None),
            Fault::Missing(_) => (StatusCode::NOT_FOUND, None),
            Fault::Conflict(_) => (StatusCode::CONFLICT, None),
            Fault::InProgress(_) => (StatusCode::CONFLICT, Some("idempotency_in_progress")),
            Fault::Mismatch(_) => (StatusCode::CONFLICT, Some("idempotency_request_mismatch")),
            Fault::NoRoom(_) => (StatusCode::SERVICE_UNAVAILABLE, Some("sandbox_capacity_unavailable")),
            Fault::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, None),
            Fault::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, Some("internal_server_error")),
        };
        Self { status, code, message: fault.to_string() }
    }
}

impl Failure {
    fn json(&self) -> Value {
        let mut body = json!({ "code": self.status.as_u16(), "message": self.message });
        if let Some(code) = self.code {
            body["error_code"] = code.into();
        }
        body
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::warn!(status = self.status.as_u16(), message = self.message, "a request failed");
        }
        (self.status, Json(self.json())).into_response()
    }
}

type Answer<T> = Result<T, Failure>;

fn read<T: DeserializeOwned>(body: &Bytes) -> Answer<T> {
    let body: &[u8] = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(body).map_err(|error| refused(format!("the request cannot be read: {error}")))
}

fn sandbox_id(text: &str) -> Answer<SandboxId> {
    // The SDK of old wrote ID-CLIENT.
    let id = text.split_once('-').map_or(text, |(id, _)| id);
    id.parse().map_err(|_| Fault::Missing(format!("Sandbox {text} not found")).into())
}

const fn millis(seconds: u64) -> u64 {
    seconds.saturating_mul(1_000)
}

pub fn router(api: Arc<Api>) -> Router {
    Router::new()
        .route("/sandboxes", post(create_v1).get(list_running))
        .route("/v2/sandboxes", post(create_v2).get(list))
        .route("/sandboxes/metrics", get(metrics_of_many))
        .route("/sandboxes/{id}", get(detail).delete(kill))
        .route("/sandboxes/{id}/pause", post(pause))
        .route("/sandboxes/{id}/resume", post(resume))
        .route("/sandboxes/{id}/connect", post(connect))
        .route("/v2/sandboxes/{id}/connect", post(connect))
        .route("/sandboxes/{id}/timeout", post(set_timeout))
        .route("/sandboxes/{id}/refreshes", post(refresh))
        .route("/sandboxes/{id}/network", put(set_network))
        .route("/sandboxes/{id}/fork", post(fork))
        .route("/sandboxes/{id}/snapshots", post(snapshot))
        .route("/sandboxes/{id}/metrics", get(metrics))
        .route("/snapshots", get(snapshots))
        .route("/templates", get(templates))
        .route("/templates/{id}", delete(forget))
        .route("/templates/aliases/{alias}", get(alias))
        .route("/sandbar/templates", post(build))
        .fallback(async || Failure {
            status: StatusCode::NOT_FOUND,
            code: None,
            message: "this server has no such call".to_owned(),
        })
        .layer(middleware::from_fn_with_state(Arc::clone(&api), let_in))
        .route("/health", get(async || StatusCode::OK))
        .with_state(api)
}

fn shows(headers: &HeaderMap, key: &str) -> bool {
    let told = |name: &str| headers.get(name)?.to_str().ok();
    let bearer = told("authorization").and_then(|value| value.strip_prefix("Bearer "));
    told("x-api-key").or(bearer).is_some_and(|shown| same(shown, key))
}

async fn let_in(State(api): Shared, request: Request<Body>, next: Next) -> Response {
    if shows(request.headers(), &api.key) {
        return next.run(request).await;
    }
    Failure { status: StatusCode::UNAUTHORIZED, code: None, message: "the API key is missing or wrong".to_owned() }
        .into_response()
}

// Sandboxes, as they are written.

fn brief(api: &Api, sandbox: &Sandbox) -> Value {
    let record = &sandbox.record;
    let keyring = api.sandboxes.keyring();
    let mut body = json!({
        "templateID": record.template,
        "sandboxID": record.id.as_str(),
        "clientID": "sandbar",
        "envdVersion": record.envd,
        "envdAccessToken": keyring.envd_token(&record.id),
        "domain": api.domain,
        "cpuCount": sandbox.vm.cpus,
        "memoryMB": sandbox.vm.memory_mb,
    });
    if let Some(alias) = &record.alias {
        body["alias"] = alias.as_str().into();
    }
    if !record.network.public() {
        body["trafficAccessToken"] = keyring.traffic_token(&record.id).into();
    }
    body
}

fn listed(sandbox: &Sandbox) -> Value {
    let record = &sandbox.record;
    let mut body = json!({
        "templateID": record.template,
        "sandboxID": record.id.as_str(),
        "clientID": "sandbar",
        "startedAt": clock::text(record.started),
        "endAt": clock::text(record.ends),
        "cpuCount": sandbox.vm.cpus,
        "memoryMB": sandbox.vm.memory_mb,
        "diskSizeMB": record.disk_mb,
        "metadata": record.metadata,
        "state": if sandbox.vm.phase == Phase::Running { "running" } else { "paused" },
        "envdVersion": record.envd,
        "pausedRetentionSeconds": null,
        "expiresAt": null,
    });
    if let Some(alias) = &record.alias {
        body["alias"] = alias.as_str().into();
    }
    body
}

async fn detail(State(api): Shared, Path(id): Path<String>) -> Answer<Json<Value>> {
    let sandbox = api.sandboxes.get(&sandbox_id(&id)?)?;
    let record = &sandbox.record;
    let mut body = listed(&sandbox);
    body["envdAccessToken"] = api.sandboxes.keyring().envd_token(&record.id).into();
    body["domain"] = api.domain.as_str().into();
    body["network"] = json!(record.network);
    body["lifecycle"] = json!({
        "autoResume": record.auto_resume,
        "onTimeout": if record.on_timeout == OnTimeout::Kill { "kill" } else { "pause" },
    });
    if let Some(internet) = record.internet {
        body["allowInternetAccess"] = internet.into();
    }
    Ok(Json(body))
}

// Making one.

#[derive(Deserialize)]
struct Enabled {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewSandbox {
    #[serde(rename = "templateID")]
    template: String,
    timeout: Option<u64>,
    cpu_count: Option<u32>,
    #[serde(rename = "memoryMB")]
    memory_mb: Option<u64>,
    #[serde(default)]
    auto_pause: bool,
    auto_pause_memory: Option<bool>,
    auto_resume: Option<Enabled>,
    #[serde(rename = "allow_internet_access")]
    internet: Option<bool>,
    network: Option<NetworkConfig>,
    metadata: Option<BTreeMap<String, String>>,
    env_vars: Option<BTreeMap<String, String>>,
    paused_retention_seconds: Option<Value>,
    mcp: Option<Value>,
    iam: Option<Value>,
    volume_mounts: Option<Vec<Value>>,
}

fn once(headers: &HeaderMap, body: &Bytes) -> Answer<Option<Once>> {
    let Some(key) = headers.get("idempotency-key") else { return Ok(None) };
    let key = key.to_str().unwrap_or_default();
    let fits = (1..=255).contains(&key.len())
        && key.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !fits {
        return Err(refused("an Idempotency-Key has 1 to 255 lowercase letters, digits and hyphens"));
    }
    Ok(Some(Once { key: key.to_owned(), request: fingerprint(body) }))
}

async fn create(api: &Api, headers: &HeaderMap, body: &Bytes, timeout: u64) -> Answer<Response> {
    let asked: NewSandbox = read(body)?;
    for (name, there) in [
        ("pausedRetentionSeconds", asked.paused_retention_seconds.is_some()),
        ("mcp", asked.mcp.is_some()),
        ("iam", asked.iam.is_some()),
        ("volumeMounts", asked.volume_mounts.is_some_and(|mounts| !mounts.is_empty())),
    ] {
        if there {
            return Err(refused(format!("{name} is not supported by this server")));
        }
    }
    let auto_resume = asked.auto_resume.is_some_and(|auto| auto.enabled);
    let on_timeout = match (asked.auto_pause, asked.auto_pause_memory.unwrap_or(true)) {
        (false, _) => OnTimeout::Kill,
        (true, true) => OnTimeout::Pause,
        (true, false) if auto_resume => {
            return Err(refused("autoResume needs the memory that autoPauseMemory: false leaves out"));
        }
        (true, false) => OnTimeout::PauseFilesystem,
    };
    let new = New {
        template: asked.template,
        timeout: millis(asked.timeout.unwrap_or(timeout)),
        on_timeout,
        auto_resume,
        network: asked.network.unwrap_or_default(),
        internet: asked.internet,
        metadata: asked.metadata.unwrap_or_default(),
        env: asked.env_vars.unwrap_or_default(),
        cpus: asked.cpu_count,
        memory_mb: asked.memory_mb,
        once: once(headers, body)?,
    };
    let sandbox = api.sandboxes.create(new).await?;
    Ok((StatusCode::CREATED, Json(brief(api, &sandbox))).into_response())
}

async fn create_v1(State(api): Shared, headers: HeaderMap, body: Bytes) -> Answer<Response> {
    create(&api, &headers, &body, 15).await
}

async fn create_v2(State(api): Shared, headers: HeaderMap, body: Bytes) -> Answer<Response> {
    create(&api, &headers, &body, 300).await
}

// Finding them.

type Asked = Query<Vec<(String, String)>>;

fn given<'a>(asked: &'a [(String, String)], name: &'a str) -> impl Iterator<Item = &'a str> {
    asked.iter().filter(move |(key, _)| key == name).map(|(_, value)| value.as_str())
}

/// Metadata to look for comes as a query within the query, whose names and values the SDK has encoded once more.
fn metadata(text: &str) -> Answer<Vec<(String, String)>> {
    let decode = |text: &str| {
        let text = text.replace('+', " ");
        let once = percent_decode_str(&text).decode_utf8_lossy().into_owned();
        percent_decode_str(&once).decode_utf8().map(std::borrow::Cow::into_owned)
    };
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Ok((decode(key)?, decode(value)?))
        })
        .collect::<Result<_, std::str::Utf8Error>>()
        .map_err(|_| refused("the metadata cannot be read"))
}

fn limit(asked: &[(String, String)]) -> Answer<usize> {
    match given(asked, "limit").next() {
        None => Ok(MOST_LISTED),
        Some(text) => text
            .parse()
            .ok()
            .filter(|limit| (1..=MOST_LISTED).contains(limit))
            .ok_or_else(|| refused(format!("limit is from 1 to {MOST_LISTED}"))),
    }
}

/// One page of what is in order, and the token of the next. A token names the last thing seen by its time and id, so
/// things that come and go meanwhile shift nothing.
fn page<T>(
    all: Vec<T>,
    newest_first: bool,
    asked: &[(String, String)],
    key: impl Fn(&T) -> (u64, String),
) -> Answer<(Vec<T>, Option<String>)> {
    let limit = limit(asked)?;
    let after = match given(asked, "nextToken").find(|token| !token.is_empty()) {
        None => None,
        Some(token) => Some(
            token
                .split_once('_')
                .and_then(|(time, id)| Some((time.parse::<u64>().ok()?, id.to_owned())))
                .ok_or_else(|| refused("nextToken cannot be read"))?,
        ),
    };
    let mut keyed: Vec<_> = all.into_iter().map(|one| (key(&one), one)).collect();
    keyed.sort_by(|(one, _), (other, _)| if newest_first { other.cmp(one) } else { one.cmp(other) });
    let mut rest = keyed
        .into_iter()
        .filter(|(key, _)| after.as_ref().is_none_or(|after| if newest_first { key < after } else { key > after }));
    let page: Vec<_> = rest.by_ref().take(limit).collect();
    let more = rest.next().is_some();
    let next = page.last().filter(|_| more).map(|((time, id), _)| format!("{time}_{id}"));
    Ok((page.into_iter().map(|(_, one)| one).collect(), next))
}

fn with_next(next: Option<String>, body: Value) -> Response {
    let mut answer = Json(body).into_response();
    if let Some(next) = next.and_then(|next| HeaderValue::from_str(&next).ok()) {
        answer.headers_mut().insert("x-next-token", next);
    }
    answer
}

fn matching(api: &Api, asked: &[(String, String)]) -> Answer<Vec<Sandbox>> {
    let wanted = match given(asked, "metadata").next() {
        Some(text) => metadata(text)?,
        None => Vec::new(),
    };
    let mut found = api.sandboxes.all();
    found.retain(|sandbox| wanted.iter().all(|(key, value)| sandbox.record.metadata.get(key) == Some(value)));
    Ok(found)
}

async fn list_running(State(api): Shared, Query(asked): Asked) -> Answer<Json<Value>> {
    let mut found = matching(&api, &asked)?;
    found.retain(|sandbox| sandbox.vm.phase == Phase::Running);
    found.sort_by_key(|sandbox| std::cmp::Reverse(sandbox.record.started));
    Ok(Json(found.iter().map(listed).collect()))
}

async fn list(State(api): Shared, Query(asked): Asked) -> Answer<Response> {
    let mut found = matching(&api, &asked)?;
    let states: Vec<&str> = given(&asked, "state").flat_map(|states| states.split(',')).collect();
    if let Some(state) = states.iter().find(|state| !["running", "paused"].contains(state)) {
        return Err(refused(format!("no sandbox has the state {state}")));
    }
    let after = given(&asked, "startedAfter")
        .next()
        .map(|text| OffsetDateTime::parse(text, &Rfc3339))
        .transpose()
        .map_err(|_| refused("startedAfter is no RFC 3339 time"))?
        .map(|time| u64::try_from(time.unix_timestamp_nanos() / 1_000_000).unwrap_or(0));
    let template = given(&asked, "template").next();
    let oldest_first = given(&asked, "order").next().is_some_and(|order| order == "asc");
    found.retain(|sandbox| {
        let state = if sandbox.vm.phase == Phase::Running { "running" } else { "paused" };
        let record = &sandbox.record;
        (states.is_empty() || states.contains(&state))
            && after.is_none_or(|after| record.started > after)
            && template.is_none_or(|name| record.template == name || record.alias.as_deref() == Some(name))
    });
    let running = found.iter().filter(|sandbox| sandbox.vm.phase == Phase::Running).count();
    let (found, next) =
        page(found, !oldest_first, &asked, |sandbox| (sandbox.record.started, sandbox.record.id.to_string()))?;
    let mut answer = with_next(next, found.iter().map(listed).collect());
    answer.headers_mut().insert("x-total-running", HeaderValue::from(running));
    Ok(answer)
}

// Changing one.

async fn kill(State(api): Shared, Path(id): Path<String>) -> Answer<StatusCode> {
    api.sandboxes.kill(&sandbox_id(&id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct WithMemory {
    memory: Option<bool>,
}

async fn pause(State(api): Shared, Path(id): Path<String>, body: Bytes) -> Answer<StatusCode> {
    let asked: WithMemory = read(&body)?;
    api.sandboxes.pause(&sandbox_id(&id)?, asked.memory.unwrap_or(true)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Connect {
    timeout: Option<u64>,
    memory: Option<bool>,
    cpu_count: Option<u32>,
    #[serde(rename = "memoryMB")]
    memory_mb: Option<u64>,
}

async fn wake(api: &Api, id: &str, asked: Connect) -> Answer<(Sandbox, bool)> {
    let id = sandbox_id(id)?;
    let now = api.sandboxes.get(&id)?;
    if asked.memory == Some(false) && now.vm.phase == Phase::Asleep {
        return Err(refused("this server resumes a sandbox that was paused with its memory with its memory only"));
    }
    if asked.cpu_count.is_some_and(|cpus| cpus != now.vm.cpus)
        || asked.memory_mb.is_some_and(|memory| memory != now.vm.memory_mb)
    {
        return Err(refused("a sandbox keeps the size it was made with"));
    }
    Ok(api.sandboxes.connect(&id, millis(asked.timeout.unwrap_or(15))).await?)
}

async fn connect(State(api): Shared, Path(id): Path<String>, body: Bytes) -> Answer<Response> {
    let (sandbox, woke) = wake(&api, &id, read(&body)?).await?;
    let status = if woke { StatusCode::CREATED } else { StatusCode::OK };
    Ok((status, Json(brief(&api, &sandbox))).into_response())
}

async fn resume(State(api): Shared, Path(id): Path<String>, body: Bytes) -> Answer<Response> {
    let (sandbox, woke) = wake(&api, &id, read(&body)?).await?;
    if !woke {
        return Err(Fault::Conflict(format!("Sandbox {id} is running already")).into());
    }
    Ok((StatusCode::CREATED, Json(brief(&api, &sandbox))).into_response())
}

#[derive(Deserialize)]
struct Timeout {
    timeout: u64,
}

async fn set_timeout(State(api): Shared, Path(id): Path<String>, body: Bytes) -> Answer<StatusCode> {
    let asked: Timeout = read(&body)?;
    api.sandboxes.set_timeout(&sandbox_id(&id)?, millis(asked.timeout), false).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Refresh {
    duration: Option<u64>,
}

async fn refresh(State(api): Shared, Path(id): Path<String>, body: Bytes) -> Answer<StatusCode> {
    let asked: Refresh = read(&body)?;
    let duration = asked.duration.unwrap_or(15);
    if duration > 3_600 {
        return Err(refused("duration is at most 3600"));
    }
    api.sandboxes.set_timeout(&sandbox_id(&id)?, millis(duration), true).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct NetworkUpdate {
    #[serde(rename = "allow_internet_access")]
    internet: Option<bool>,
    #[serde(flatten)]
    network: NetworkConfig,
}

async fn set_network(State(api): Shared, Path(id): Path<String>, body: Bytes) -> Answer<StatusCode> {
    let asked: NetworkUpdate = read(&body)?;
    api.sandboxes.set_network(&sandbox_id(&id)?, asked.network, asked.internet).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Fork {
    count: Option<usize>,
    timeout: Option<u64>,
}

async fn fork(State(api): Shared, Path(id): Path<String>, body: Bytes) -> Answer<Response> {
    let asked: Fork = read(&body)?;
    let count = asked.count.unwrap_or(1);
    if !(1..=MOST_FORKS).contains(&count) {
        return Err(refused(format!("count is from 1 to {MOST_FORKS}")));
    }
    let forks = api.sandboxes.fork(&sandbox_id(&id)?, count, millis(asked.timeout.unwrap_or(15))).await?;
    let forks: Vec<Value> = forks
        .into_iter()
        .map(|fork| match fork {
            Ok(sandbox) => json!({ "sandbox": brief(&api, &sandbox) }),
            Err(fault) => json!({ "error": Failure::from(fault).json() }),
        })
        .collect();
    Ok((StatusCode::CREATED, Json(forks)).into_response())
}

// Snapshots and templates.

#[derive(Deserialize)]
struct Snapshot {
    name: Option<String>,
    memory: Option<bool>,
}

fn names(alias: Option<&str>) -> Vec<String> {
    alias.filter(|alias| !alias.is_empty()).map(|alias| format!("{alias}:default")).into_iter().collect()
}

async fn snapshot(State(api): Shared, Path(id): Path<String>, body: Bytes) -> Answer<Response> {
    let asked: Snapshot = read(&body)?;
    let (snapshot, name) = api.sandboxes.snapshot(&sandbox_id(&id)?, asked.name, asked.memory.unwrap_or(true)).await?;
    let body = json!({ "snapshotID": snapshot, "names": names(name.as_deref()) });
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

async fn snapshots(State(api): Shared, Query(asked): Asked) -> Answer<Response> {
    let mut found = api.sandboxes.snapshots().await?;
    if let Some(of) = given(&asked, "sandboxID").next() {
        found.retain(|point| told(point, ID) == of);
    }
    let (found, next) = page(found, true, &asked, |point| (point.made, told(point, TEMPLATE).to_owned()))?;
    let body = found
        .iter()
        .map(|point| json!({ "snapshotID": told(point, TEMPLATE), "names": names(Some(told(point, ALIAS))) }))
        .collect();
    Ok(with_next(next, body))
}

fn template(point: &Point) -> Value {
    let made = clock::text(point.made);
    json!({
        "templateID": told(point, TEMPLATE),
        "buildID": point.id,
        "cpuCount": point.cpus,
        "memoryMB": point.memory_mb,
        "diskSizeMB": told(point, DISK).parse::<u64>().unwrap_or(0),
        "public": false,
        "aliases": [told(point, ALIAS)],
        "names": [told(point, ALIAS)],
        "createdAt": made,
        "updatedAt": made,
        "createdBy": null,
        "lastSpawnedAt": null,
        "spawnCount": 0,
        "buildCount": 1,
        "envdVersion": told(point, ENVD),
        "buildStatus": "ready",
    })
}

async fn templates(State(api): Shared) -> Answer<Json<Value>> {
    Ok(Json(api.sandboxes.templates().await?.iter().map(template).collect()))
}

async fn alias(State(api): Shared, Path(alias): Path<String>) -> Answer<Json<Value>> {
    let found = api.sandboxes.templates().await?.into_iter().find(|point| told(point, ALIAS) == alias);
    let point = found.ok_or_else(|| Fault::Missing(format!("template '{alias}' not found")))?;
    Ok(Json(json!({ "templateID": told(&point, TEMPLATE), "public": false })))
}

async fn forget(State(api): Shared, Path(id): Path<String>) -> Answer<StatusCode> {
    api.sandboxes.forget(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewTemplate {
    name: String,
    image: String,
    cpu_count: Option<u32>,
    #[serde(rename = "memoryMB")]
    memory_mb: Option<u64>,
    #[serde(rename = "diskSizeMB")]
    disk_mb: Option<u64>,
    #[serde(default)]
    start: Vec<String>,
    ready_port: Option<u16>,
}

async fn build(State(api): Shared, body: Bytes) -> Answer<Response> {
    let asked: NewTemplate = read(&body)?;
    let fits = (1..=128).contains(&asked.name.len())
        && asked.name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte));
    if !fits {
        return Err(refused("a template's name has 1 to 128 lowercase letters, digits, hyphens and underscores"));
    }
    let build = Build {
        image: asked.image,
        cpus: asked.cpu_count.unwrap_or(2),
        memory_mb: asked.memory_mb.unwrap_or(512),
        disk_mb: asked.disk_mb.unwrap_or(0),
        start: asked.start,
        ready_port: asked.ready_port,
    };
    let id = api.sandboxes.build(asked.name, build).await?;
    Ok((StatusCode::CREATED, Json(json!({ "templateID": id }))).into_response())
}

// What they use.

fn measured(now: &Metrics) -> Value {
    json!({
        "timestamp": clock::text(millis(u64::try_from(now.ts).unwrap_or(0))),
        "timestampUnix": now.ts,
        "cpuCount": now.cpu_count,
        "cpuUsedPct": now.cpu_used_pct,
        "memUsed": now.mem_used,
        "memTotal": now.mem_total,
        "memCache": now.mem_cache,
        "diskUsed": now.disk_used,
        "diskTotal": now.disk_total,
    })
}

/// What a sandbox uses now, when now is within the time asked for: nothing is kept of what it used before.
async fn metrics(State(api): Shared, Path(id): Path<String>, Query(asked): Asked) -> Answer<Json<Value>> {
    let id = sandbox_id(&id)?;
    let bound = |name| given(&asked, name).next().and_then(|text| text.parse::<u64>().ok());
    api.sandboxes.get(&id)?;
    let now = clock::now() / 1_000;
    // The caller took its end of the time before it asked.
    let within = bound("start").is_none_or(|start| start <= now) && bound("end").is_none_or(|end| end + 5 >= now);
    let found = if within { api.sandboxes.metrics(&id).await? } else { None };
    Ok(Json(found.iter().map(measured).collect()))
}

async fn metrics_of_many(State(api): Shared, Query(asked): Asked) -> Answer<Json<Value>> {
    let ids: Vec<SandboxId> =
        given(&asked, "sandbox_ids").flat_map(|ids| ids.split(',')).filter_map(|id| sandbox_id(id).ok()).collect();
    if ids.len() > MOST_LISTED {
        return Err(refused(format!("at most {MOST_LISTED} sandboxes at once")));
    }
    let found = join_all(ids.iter().map(async |id| (id.to_string(), api.sandboxes.metrics(id).await))).await;
    let found: HashMap<String, Value> =
        found.into_iter().filter_map(|(id, now)| Some((id, measured(&now.ok()??)))).collect();
    Ok(Json(json!({ "sandboxes": found })))
}
