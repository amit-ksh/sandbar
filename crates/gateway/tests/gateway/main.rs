//! The gateway against a cluster in memory: each test has one of its own, so they all run at once.

#![allow(clippy::unwrap_used, clippy::panic, reason = "that is how a test fails")]

mod fake;
mod http;
mod life;
mod templates;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fake::Fake;
use sandbar_core::identity::build_id;
use sandbar_core::{Keyring, NetworkConfig, OnTimeout};
use sandbar_gateway::files::Files;
use sandbar_gateway::sandboxes::{New, Sandboxes};
use sandbar_gateway::templates::{From, Job, Recipe, Size, State, Templates};

pub const SECRET: [u8; 32] = [7; 32];

pub fn gateway(cluster: &Arc<Fake>) -> Arc<Sandboxes> {
    let sandboxes = Sandboxes::new(cluster.clone(), Keyring::new(SECRET).unwrap());
    tokio::spawn(Arc::clone(&sandboxes).reap());
    sandboxes
}

/// A cluster with the template `base`, and a gateway on it.
pub async fn ready() -> (Arc<Fake>, Arc<Sandboxes>) {
    let cluster = Arc::new(Fake::default());
    let sandboxes = gateway(&cluster);
    build(&builder(&cluster), "base", recipe()).await;
    (cluster, sandboxes)
}

pub const SIZE: Size = Size { cpus: 2, memory_mb: 512, disk_mb: 10_240 };

/// Files go to a directory of each test's own.
pub fn builder(cluster: &Arc<Fake>) -> Arc<Templates> {
    Templates::new(cluster.clone(), Files::new(Path::new(env!("CARGO_TARGET_TMPDIR")).join(build_id())))
}

pub fn recipe() -> Recipe {
    Recipe { from: From::Image("image".to_owned(), None), force: false, steps: vec![], start: None, ready: None }
}

/// Builds to the end, however that is.
pub async fn attempt(templates: &Arc<Templates>, name: &str, recipe: Recipe) -> Arc<Job> {
    let job = templates.ask(name, &[], SIZE).await.unwrap();
    templates.start(Arc::clone(&job), recipe).unwrap().await.unwrap();
    job
}

pub async fn build(templates: &Arc<Templates>, name: &str, recipe: Recipe) -> Arc<Job> {
    let job = attempt(templates, name, recipe).await;
    assert_eq!(job.state(), State::Ready);
    job
}

pub fn new() -> New {
    New {
        template: "base".to_owned(),
        timeout: 60_000,
        on_timeout: OnTimeout::Kill,
        auto_resume: false,
        network: NetworkConfig::default(),
        internet: None,
        metadata: BTreeMap::new(),
        env: BTreeMap::new(),
        cpus: None,
        memory_mb: None,
        once: None,
    }
}

/// Waits until something is so, for at most two seconds.
pub async fn until(what: &str, is_so: impl Fn() -> bool) {
    for _ in 0..400 {
        if is_so() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("it never came to be that {what}");
}
