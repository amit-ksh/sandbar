//! What the gateway asks of a cluster. [`crate::on_virtax`] answers it with virtax; the tests, with a cluster in
//! memory whose machines run a stand-in for envd.

use async_trait::async_trait;
use sandbar_core::{Egress, Labels};
use tokio::io::{AsyncRead, AsyncWrite};

/// Why something was not done, in the terms a caller can act on.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Fault {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Missing(String),
    #[error("{0}")]
    Conflict(String),
    /// The same request is being answered already.
    #[error("{0}")]
    InProgress(String),
    /// Another request had this idempotency key.
    #[error("{0}")]
    Mismatch(String),
    #[error("{0}")]
    NoRoom(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Running,
    /// Hibernated: its memory is in the pool, and no worker holds it.
    Asleep,
    /// Stopped: there is its disk alone.
    Off,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vm {
    pub id: String,
    pub labels: Labels,
    pub phase: Phase,
    pub cpus: u32,
    pub memory_mb: u64,
    pub address: Option<String>,
    pub egress: Egress,
}

/// A point a sandbox can start from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Point {
    pub id: String,
    pub labels: Labels,
    pub cpus: u32,
    pub memory_mb: u64,
    /// Milliseconds since the epoch.
    pub made: u64,
}

#[derive(Clone, Debug)]
pub struct Spawn {
    pub point: String,
    /// Boot from the point's disk, leaving its memory.
    pub cold: bool,
    /// CPUs and memory, for one that boots. One that goes on from memory has the size it had.
    pub size: Option<(u32, u64)>,
    pub labels: Labels,
    pub egress: Egress,
}

/// An account at the registry of an image.
#[derive(Clone)]
pub struct SignIn {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignIn(..)")
    }
}

#[derive(Clone, Debug)]
pub struct Build {
    pub image: String,
    pub sign_in: Option<SignIn>,
    pub cpus: u32,
    pub memory_mb: u64,
    /// The disk is grown to this, when it is smaller.
    pub disk_mb: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    Loopback,
    /// The machine's own address, where what listens on its loopback alone is not reached.
    Address(String),
}

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

#[async_trait]
pub trait Cluster: Send + Sync + 'static {
    /// Every machine that is a sandbox.
    async fn vms(&self) -> Result<Vec<Vm>, Fault>;

    /// One of them as it is now. One that is on its way from one phase to another is waited for.
    async fn vm(&self, vm: &str) -> Result<Vm, Fault>;

    /// Every point sandbar made and keeps.
    async fn points(&self) -> Result<Vec<Point>, Fault>;

    /// Starts a machine from a point, on a network of its own, and waits until it runs. When it fails, nothing it made
    /// is left.
    async fn spawn(&self, spawn: Spawn) -> Result<Vm, Fault>;

    /// Boots a machine from an image, with envd in it.
    async fn boot(&self, build: Build, labels: &Labels) -> Result<Vm, Fault>;

    /// Gives a machine exactly these labels.
    async fn label(&self, vm: &str, labels: &Labels) -> Result<(), Fault>;

    async fn egress(&self, vm: &str, egress: &Egress) -> Result<(), Fault>;

    /// Lets go of the worker, keeping the machine's memory or its disk alone.
    async fn suspend(&self, vm: &str, memory: bool) -> Result<(), Fault>;

    /// Runs a suspended machine again, and waits until it does.
    async fn resume(&self, vm: &str) -> Result<Vm, Fault>;

    /// Takes a point of a machine and waits until machines can start from it.
    async fn capture(&self, vm: &str, labels: &Labels) -> Result<String, Fault>;

    /// Gives a point exactly these labels.
    async fn relabel(&self, point: &str, labels: &Labels) -> Result<(), Fault>;

    async fn forget(&self, point: &str) -> Result<(), Fault>;

    /// Removes a machine, its disk and its network. One that is gone already is no fault.
    async fn destroy(&self, vm: &str) -> Result<(), Fault>;

    /// Connects to a port of a machine. A port nothing listens on is [`Fault::Unavailable`].
    async fn dial(&self, vm: &str, to: &To, port: u16) -> Result<Box<dyn Io>, Fault>;

    /// Removes what a gateway that ended in the middle of something left behind, and says how much it was.
    async fn sweep(&self) -> Result<usize, Fault>;
}
