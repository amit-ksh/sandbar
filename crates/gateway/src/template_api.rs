//! E2B's calls for templates: building them, finding them, and moving their tags.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use sandbar_core::identity::same;
use sandbar_core::record::{ALIAS, DISK, ENVD, TEMPLATE};
use sandbar_core::template::{name_and_tag, tags};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{Answer, Api, Asked, Shared, given, page, read, refused, with_next};
use crate::clock;
use crate::cluster::{Fault, Point, SignIn};
use crate::files::is_hash;
use crate::sandboxes::told;
use crate::server::Secure;
use crate::steps::{Entry, Level, Step};
use crate::templates::{BUILD, From, Job, Recipe, Size, State as Doing};

const CPUS: u32 = 2;
const MEMORY_MB: u64 = 1_024;
/// What a template's disk has at least. A disk holds in the pool what was written to it, not its size.
const DISK_MB: u64 = 10_240;
const MOST_LOGS: usize = 100;
/// How long an upload may be begun with the address it was given.
const UPLOAD: u64 = 3_600_000;

pub fn router() -> Router<Arc<Api>> {
    Router::new()
        .route("/v3/templates", post(ask))
        .route("/templates", get(all))
        .route("/v2/templates", get(all))
        .route("/templates/{id}", get(with_builds))
        .route("/v2/templates/{id}", get(one))
        .route("/templates/aliases/{alias}", get(alias))
        .route("/templates/tags", post(assign).delete(remove))
        .route("/templates/{id}/tags", get(tagged))
        .route("/templates/{id}/files/{hash}", get(upload_link))
        .route("/v2/templates/{id}/builds/{build}", post(start))
        .route("/templates/{id}/builds/{build}/status", get(status))
}

/// Where files go. Its address holds a signature in place of the API key.
pub fn uploads() -> Router<Arc<Api>> {
    Router::new().route("/sandbar/files/{hash}", put(upload))
}

// Building.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewBuild {
    name: Option<String>,
    alias: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    cpu_count: Option<u32>,
    max_cpu_count: Option<u32>,
    #[serde(rename = "memoryMB")]
    memory_mb: Option<u64>,
    #[serde(rename = "maxMemoryMB")]
    max_memory_mb: Option<u64>,
    #[serde(rename = "minFreeDiskMb")]
    free_mb: Option<u64>,
}

async fn ask(State(api): Shared, body: Bytes) -> Answer<Response> {
    let asked: NewBuild = read(&body)?;
    let name = asked.name.or(asked.alias).ok_or_else(|| refused("a template needs a name"))?;
    let size = Size {
        cpus: asked.cpu_count.unwrap_or(CPUS),
        memory_mb: asked.memory_mb.unwrap_or(MEMORY_MB),
        disk_mb: DISK_MB.saturating_add(asked.free_mb.unwrap_or(0)),
    };
    if asked.max_cpu_count.is_some_and(|most| most != size.cpus)
        || asked.max_memory_mb.is_some_and(|most| most != size.memory_mb)
    {
        return Err(refused(
            "this server's sandboxes keep the size of their template: maxCpuCount and maxMemoryMB are not supported",
        ));
    }
    let job = api.templates.ask(&name, &asked.tags, size).await?;
    let body = json!({
        "templateID": job.template,
        "buildID": job.id,
        "public": false,
        "names": [job.name],
        "tags": job.tags,
        "aliases": [job.name],
    });
    Ok((StatusCode::ACCEPTED, Json(body)).into_response())
}

async fn upload_link(
    State(api): Shared,
    Extension(Secure(secure)): Extension<Secure>,
    Path((_, hash)): Path<(String, String)>,
    headers: HeaderMap,
) -> Answer<Response> {
    let present = api.templates.files.has(&hash).await?;
    let until = clock::now() + UPLOAD;
    let signature = api.sandboxes.keyring().upload_signature(&hash, until);
    let told = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    // By the name this very request came to, behind a proxy too.
    let host = told("host").map_or_else(|| format!("api.{}", api.domain), str::to_owned);
    let scheme = told("x-forwarded-proto").unwrap_or(if secure { "https" } else { "http" });
    let url = format!("{scheme}://{host}/sandbar/files/{hash}?until={until}&signature={signature}");
    Ok((StatusCode::CREATED, Json(json!({ "present": present, "url": url }))).into_response())
}

#[derive(Deserialize)]
struct Signed {
    until: u64,
    signature: String,
}

async fn upload(
    State(api): Shared,
    Path(hash): Path<String>,
    Query(signed): Query<Signed>,
    body: Body,
) -> Answer<StatusCode> {
    let signature = api.sandboxes.keyring().upload_signature(&hash, signed.until);
    if !is_hash(&hash) || !same(&signature, &signed.signature) || signed.until < clock::now() {
        return Err(refused("this address to upload to is not valid, or no longer"));
    }
    api.templates.files.keep(&hash, body).await?;
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewRecipe {
    from_image: Option<String>,
    from_template: Option<String>,
    from_image_registry: Option<Registry>,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    steps: Vec<NewStep>,
    start_cmd: Option<String>,
    ready_cmd: Option<String>,
}

#[derive(Deserialize)]
struct Registry {
    #[serde(rename = "type")]
    kind: String,
    username: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewStep {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    args: Vec<String>,
    files_hash: Option<String>,
    force: Option<bool>,
}

async fn start(State(api): Shared, Path((id, build)): Path<(String, String)>, body: Bytes) -> Answer<StatusCode> {
    let job = api.templates.job(&id, &build)?;
    let asked: NewRecipe = read(&body)?;
    let sign_in = match asked.from_image_registry {
        None => None,
        Some(Registry { kind, username: Some(username), password: Some(password) }) if kind == "registry" => {
            Some(SignIn { username, password })
        }
        Some(Registry { kind, .. }) => {
            return Err(refused(format!(
                "this server signs in to a registry with a user name and a password, not as '{kind}'"
            )));
        }
    };
    let from = match (asked.from_image, asked.from_template) {
        (Some(image), None) if !image.is_empty() => From::Image(image, sign_in),
        (None, Some(template)) if !template.is_empty() => From::Template(template),
        _ => return Err(refused("a template is built from an image or from a template")),
    };
    let step = |step: NewStep| Step {
        kind: step.kind.to_uppercase(),
        args: step.args,
        files: step.files_hash,
        force: step.force.unwrap_or(false),
    };
    let said = |command: Option<String>| command.filter(|command| !command.trim().is_empty());
    let recipe = Recipe {
        from,
        force: asked.force,
        steps: asked.steps.into_iter().map(step).collect(),
        start: said(asked.start_cmd),
        ready: said(asked.ready_cmd),
    };
    // It goes on by itself, and its job says how it does.
    drop(api.templates.start(job, recipe)?);
    Ok(StatusCode::ACCEPTED)
}

const fn word(level: Level) -> &'static str {
    match level {
        Level::Debug => "debug",
        Level::Info => "info",
        Level::Warn => "warn",
        Level::Error => "error",
    }
}

fn logged(entry: &Entry) -> Value {
    json!({
        "timestamp": clock::text(entry.at),
        "message": entry.message,
        "level": word(entry.level),
        "step": entry.step,
    })
}

fn doing(job: &Job, offset: usize, limit: usize, least: Level) -> Value {
    // First how it does and then its log, so that one said to be over has its whole log.
    let state = job.state();
    let log: Vec<Value> = job.log.entries(|entries| {
        entries.iter().filter(|entry| entry.level >= least).skip(offset).take(limit).map(logged).collect()
    });
    let mut body = json!({
        "templateID": job.template,
        "buildID": job.id,
        "logs": [],
        "logEntries": log,
        "status": match state {
            Doing::Waiting => "waiting",
            Doing::Building => "building",
            Doing::Ready => "ready",
            Doing::Failed(..) => "error",
        },
    });
    if let Doing::Failed(step, why) = state {
        body["reason"] = json!({ "message": why, "step": step });
    }
    body
}

async fn status(
    State(api): Shared,
    Path((id, build)): Path<(String, String)>,
    Query(asked): Asked,
) -> Answer<Json<Value>> {
    let number = |name| given(&asked, name).next().and_then(|text| text.parse::<usize>().ok());
    let least = match given(&asked, "level").next() {
        Some("debug") => Level::Debug,
        Some("warn") => Level::Warn,
        Some("error") => Level::Error,
        _ => Level::Info,
    };
    let limit = number("limit").unwrap_or(MOST_LOGS).min(MOST_LOGS);
    match api.templates.job(&id, &build) {
        Ok(job) => Ok(Json(doing(&job, number("logsOffset").unwrap_or(0), limit, least))),
        // A gateway that restarted knows what came of a build, though not how.
        Err(fault) => {
            let builds = api.templates.builds(&id).await.unwrap_or_default();
            let point = builds.iter().find(|point| told(point, BUILD) == build).ok_or(fault)?;
            let body = json!({
                "templateID": told(point, TEMPLATE),
                "buildID": build,
                "logs": [],
                "logEntries": [],
                "status": "ready",
            });
            Ok(Json(body))
        }
    }
}

// Finding them.

fn disk_mb(point: &Point) -> u64 {
    told(point, DISK).parse().unwrap_or(0)
}

/// A template, by its builds, of which there is one at least and the newest is first.
fn written(builds: &[Point]) -> Option<Value> {
    let (newest, oldest) = (builds.first()?, builds.last()?);
    Some(json!({
        "templateID": told(newest, TEMPLATE),
        "buildID": told(newest, BUILD),
        "cpuCount": newest.cpus,
        "memoryMB": newest.memory_mb,
        "diskSizeMB": disk_mb(newest),
        "public": false,
        "aliases": [told(newest, ALIAS)],
        "names": [told(newest, ALIAS)],
        "createdAt": clock::text(oldest.made),
        "updatedAt": clock::text(newest.made),
        "createdBy": null,
        "lastSpawnedAt": null,
        "spawnCount": 0,
        "buildCount": builds.len(),
        "envdVersion": told(newest, ENVD),
        "buildStatus": "ready",
    }))
}

async fn all(State(api): Shared, Query(asked): Asked) -> Answer<Response> {
    let found = api.templates.all().await?;
    let key = |builds: &Vec<Point>| {
        builds.first().map_or((0, String::new()), |one| (one.made, told(one, TEMPLATE).to_owned()))
    };
    let (found, next) = page(found, true, &asked, key)?;
    Ok(with_next(next, found.iter().filter_map(|builds| written(builds)).collect()))
}

fn missing(id: &str) -> Fault {
    Fault::Missing(format!("template '{id}' not found"))
}

async fn one(State(api): Shared, Path(id): Path<String>) -> Answer<Json<Value>> {
    let builds = api.templates.builds(&id).await?;
    Ok(Json(written(&builds).ok_or_else(|| missing(&id))?))
}

async fn with_builds(State(api): Shared, Path(id): Path<String>) -> Answer<Json<Value>> {
    let builds = api.templates.builds(&id).await?;
    let mut body = written(&builds).ok_or_else(|| missing(&id))?;
    let each = |point: &Point| {
        let made = clock::text(point.made);
        json!({
            "buildID": told(point, BUILD),
            "status": "ready",
            "createdAt": made,
            "updatedAt": made,
            "finishedAt": made,
            "cpuCount": point.cpus,
            "memoryMB": point.memory_mb,
            "diskSizeMB": disk_mb(point),
            "envdVersion": told(point, ENVD),
        })
    };
    body["builds"] = builds.iter().map(each).collect();
    Ok(Json(body))
}

async fn alias(State(api): Shared, Path(alias): Path<String>) -> Answer<Json<Value>> {
    let builds = api.templates.builds(&alias).await?;
    let id = builds.first().map(|point| told(point, TEMPLATE)).ok_or_else(|| missing(&alias))?;
    Ok(Json(json!({ "templateID": id, "public": false })))
}

// Tags.

#[derive(Deserialize)]
struct Assign {
    target: String,
    tags: Vec<String>,
}

/// A tag may be written with its template's name before it, which then has to be this template's.
fn bare(names: Vec<String>, template: &str) -> Answer<Vec<String>> {
    let bare = |name: String| match name_and_tag(&name) {
        (_, None) => Ok(name),
        (of, Some(tag)) if of == template => Ok(tag.to_owned()),
        _ => Err(refused(format!("'{name}' is no tag of '{template}'"))),
    };
    names.into_iter().map(bare).collect()
}

async fn assign(State(api): Shared, body: Bytes) -> Answer<Response> {
    let asked: Assign = read(&body)?;
    let names = bare(asked.tags, name_and_tag(&asked.target).0)?;
    let build = api.templates.tag(&asked.target, &names).await?;
    Ok((StatusCode::CREATED, Json(json!({ "buildID": build, "tags": names }))).into_response())
}

#[derive(Deserialize)]
struct Remove {
    name: String,
    tags: Vec<String>,
}

async fn remove(State(api): Shared, body: Bytes) -> Answer<StatusCode> {
    let asked: Remove = read(&body)?;
    let names = bare(asked.tags, name_and_tag(&asked.name).0)?;
    api.templates.untag(&asked.name, &names).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn tagged(State(api): Shared, Path(id): Path<String>) -> Answer<Json<Value>> {
    let builds = api.templates.builds(&id).await?;
    let each = |point: &Point| {
        let (build, made) = (told(point, BUILD).to_owned(), clock::text(point.made));
        let of = |tag: &str| json!({ "tag": tag, "buildID": build, "createdAt": made });
        tags(&point.labels).map(of).collect::<Vec<_>>()
    };
    Ok(Json(builds.iter().flat_map(each).collect()))
}
