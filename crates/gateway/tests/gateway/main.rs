//! The gateway against a cluster in memory: each test has one of its own, so they all run at once.

#![allow(clippy::unwrap_used, clippy::panic, reason = "that is how a test fails")]

mod fake;
mod http;
mod life;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use fake::Fake;
use sandbar_core::{Keyring, NetworkConfig, OnTimeout};
use sandbar_gateway::cluster::Build;
use sandbar_gateway::sandboxes::{New, Sandboxes};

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
    let build =
        Build { image: "base".to_owned(), cpus: 2, memory_mb: 512, disk_mb: 0, start: vec![], ready_port: Some(8080) };
    sandboxes.build("base".to_owned(), build).await.unwrap();
    (cluster, sandboxes)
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
