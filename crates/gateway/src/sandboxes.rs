//! The life of a sandbox.
//!
//! * The cluster is the only record. What is kept here is a copy, read back from machines' labels at the start, so a
//!   gateway that is killed at any moment loses nothing but the call it was in.
//! * A change to a sandbox has its turn: no two run at once on one sandbox, and none waits for another sandbox's.
//! * A change runs to its end though its caller hangs up. A caller that gave up a create would otherwise leave a
//!   machine that nobody knows and nothing ends.
//! * A request with an idempotency key names its sandbox by that key, so sending it again finds the sandbox it made.
//! * What a killed gateway had asked for, the cluster may still agree on when the next one has looked already. So that
//!   one looks until nothing changes any more, and before each change again. A machine that comes late is taken over, or
//!   removed when its sandbox has one by then.
//! * That a sandbox is to go is in the cluster before its machine stops, as one that has stopped may also be paused. A
//!   gateway that finds it so removes it.
//! * A deadline is in the cluster before the caller is told of it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use sandbar_core::identity::{same, token_hash};
use sandbar_core::record::{ALIAS, DISK, ENVD, ID, OWNER, TEMPLATE};
use sandbar_core::{Context, Egress, Exit, Keyring, Labels, NetworkConfig, OnTimeout, Record, SandboxId};
use tokio::sync::Notify;

use crate::clock;
use crate::cluster::{Cluster, Fault, Io, Phase, Point, Spawn, To, Vm};
use crate::envd::{self, Greeting, Metrics};
use crate::on_virtax::AGENT;
use crate::process::{self, Command};
use crate::templates::{SNAPSHOTS, TEMPLATES, matches};

pub const WARM: Duration = Duration::from_secs(10);
pub const COLD: Duration = Duration::from_secs(60);
const TRY_AGAIN: u64 = 2_000;
/// The least a sandbox runs for once traffic has woken it.
const WOKEN: u64 = 300_000;
const FORKS_AT_ONCE: usize = 8;
const TAKEN_AT_ONCE: usize = 32;
/// How long nothing may have changed before a gateway that starts takes what it sees for all there is.
const SETTLED: Duration = Duration::from_millis(250);
/// Nor does it wait forever, on a cluster that others keep changing.
const MOST_LOOKS: u32 = 40;
/// Far longer than the cluster takes to agree on anything.
const LATE: Duration = Duration::from_secs(600);
/// When a sandbox ends that is being removed.
const OVER: u64 = 0;
const COLD_START: &str = "sandbar.cold";
const PIECE: &str = "piece";

#[derive(Clone, Debug)]
pub struct New {
    pub template: String,
    /// Milliseconds.
    pub timeout: u64,
    pub on_timeout: OnTimeout,
    pub auto_resume: bool,
    pub network: NetworkConfig,
    pub internet: Option<bool>,
    pub metadata: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
    pub cpus: Option<u32>,
    pub memory_mb: Option<u64>,
    pub once: Option<Once>,
}

/// An idempotency key and what tells the request it came with from another.
#[derive(Clone, Debug)]
pub struct Once {
    pub key: String,
    pub request: String,
}

#[derive(Clone, Debug)]
pub struct Sandbox {
    pub vm: Vm,
    pub record: Record,
}

struct Entry {
    turn: tokio::sync::Mutex<()>,
    now: RwLock<Option<Sandbox>>,
}

impl Entry {
    /// The sandbox as it is, or none once it is gone.
    fn now(&self) -> Option<Sandbox> {
        self.now.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set(&self, sandbox: Option<Sandbox>) {
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = sandbox;
    }
}

/// When to look at a sandbox. A time is never taken back: who looks reads the record, which may say later by then.
#[derive(Default)]
struct Due {
    at: Mutex<BTreeSet<(u64, SandboxId)>>,
    sooner: Notify,
}

impl Due {
    fn set(&self, id: &SandboxId, at: u64) {
        self.at.lock().unwrap_or_else(PoisonError::into_inner).insert((at, id.clone()));
        self.sooner.notify_one();
    }

    /// Those due by now, and when the next one is.
    fn take(&self, now: u64) -> (Vec<SandboxId>, Option<u64>) {
        let mut at = self.at.lock().unwrap_or_else(PoisonError::into_inner);
        let mut due = Vec::new();
        while at.first().is_some_and(|(at, _)| *at <= now) {
            due.extend(at.pop_first().map(|(_, id)| id));
        }
        (due, at.first().map(|(at, _)| *at))
    }
}

pub struct Sandboxes {
    cluster: Arc<dyn Cluster>,
    keyring: Keyring,
    known: RwLock<HashMap<SandboxId, Arc<Entry>>>,
    /// Those being made or taken over now.
    making: Mutex<HashSet<SandboxId>>,
    /// Those that ended a short time ago, with their machines.
    ended: Mutex<HashMap<SandboxId, (String, Instant)>>,
    due: Due,
}

/// Holds an id for as long as its sandbox is being made.
struct Making(Arc<Sandboxes>, SandboxId);

impl Drop for Making {
    fn drop(&mut self) {
        self.0.making.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.1);
    }
}

fn greeting<'a>(record: &'a Record, token: &'a str, env: Option<&'a BTreeMap<String, String>>) -> Greeting<'a> {
    Greeting { token: Some(token), env, user: Some(&record.user), workdir: record.workdir.as_deref() }
}

/// What a sandbox may reach by name.
fn names(record: &Record) -> Result<Option<Exit>, Fault> {
    Exit::plan(&record.network, record.internet).map_err(unfit)
}

/// What a sandbox's commands have: its template's variables, and its own before those.
fn variables(source: &Point, new: &New) -> Result<BTreeMap<String, String>, Fault> {
    let mut env = Context::get(&source.labels).map_err(unfit)?.env;
    env.extend(new.env.clone());
    Ok(env)
}

fn no_sandbox(id: &SandboxId) -> Fault {
    Fault::Missing(format!("Sandbox {id} not found"))
}

fn unfit(error: impl std::fmt::Display) -> Fault {
    Fault::Invalid(error.to_string())
}

/// Runs work that is not left half done when its caller hangs up.
pub async fn to_the_end<T: Send + 'static>(
    work: impl Future<Output = Result<T, Fault>> + Send + 'static,
) -> Result<T, Fault> {
    tokio::spawn(work).await.unwrap_or_else(|error| Err(Fault::Internal(format!("a change broke off: {error}"))))
}

/// A template's id without its tag: `ID:default` is `ID`.
fn untagged(name: &str) -> &str {
    name.split_once(':').map_or(name, |(name, _)| name)
}

#[must_use]
pub fn is_kind(point: &Point, kind: &str) -> bool {
    point.labels.get(OWNER).is_some_and(|owner| owner == kind)
}

pub fn told<'a>(point: &'a Point, key: &str) -> &'a str {
    point.labels.get(key).map_or("", String::as_str)
}

impl Sandboxes {
    pub fn new(cluster: Arc<dyn Cluster>, keyring: Keyring) -> Arc<Self> {
        Arc::new(Self {
            cluster,
            keyring,
            known: RwLock::default(),
            making: Mutex::default(),
            ended: Mutex::default(),
            due: Due::default(),
        })
    }

    #[must_use]
    pub const fn keyring(&self) -> &Keyring {
        &self.keyring
    }

    fn entry(&self, id: &SandboxId) -> Result<Arc<Entry>, Fault> {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        known.get(id).cloned().ok_or_else(|| no_sandbox(id))
    }

    fn keep(&self, sandbox: Sandbox) {
        let (id, ends, runs) = (sandbox.record.id.clone(), sandbox.record.ends, sandbox.vm.phase == Phase::Running);
        let entry = Arc::new(Entry { turn: tokio::sync::Mutex::default(), now: RwLock::new(Some(sandbox)) });
        self.known.write().unwrap_or_else(PoisonError::into_inner).insert(id.clone(), entry);
        if runs {
            self.due.set(&id, ends);
        }
    }

    /// None while somebody else holds the id.
    fn hold(self: &Arc<Self>, id: &SandboxId) -> Option<Making> {
        let free = self.making.lock().unwrap_or_else(PoisonError::into_inner).insert(id.clone());
        free.then(|| Making(Arc::clone(self), id.clone()))
    }

    fn has_ended(&self, id: &SandboxId, vm: &str) {
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        ended.insert(id.clone(), (vm.to_owned(), Instant::now()));
    }

    fn drop_entry(&self, id: &SandboxId) {
        self.known.write().unwrap_or_else(PoisonError::into_inner).remove(id);
    }

    pub fn get(&self, id: &SandboxId) -> Result<Sandbox, Fault> {
        self.entry(id)?.now().ok_or_else(|| no_sandbox(id))
    }

    pub fn all(&self) -> Vec<Sandbox> {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        known.values().filter_map(|entry| entry.now()).collect()
    }

    fn labels(&self, record: &Record) -> Result<Labels, Fault> {
        record.labels(&token_hash(&self.keyring.envd_token(&record.id))).map_err(unfit)
    }

    /// Takes over what the cluster has. Called once, before anything is served.
    pub async fn recover(self: &Arc<Self>) -> Result<usize, Fault> {
        let mut looked = Instant::now();
        self.take_over(self.cluster.vms().await?).await;
        for _ in 0..MOST_LOOKS {
            tokio::time::sleep(SETTLED.saturating_sub(looked.elapsed())).await;
            looked = Instant::now();
            match self.reconcile().await? {
                0 => break,
                late => tracing::info!(late, "what the gateway before had asked for came since the last look"),
            }
        }
        Ok(self.all().len())
    }

    /// Takes over those machines of a list that are new here or removes them, and answers how many those were.
    async fn take_over(self: &Arc<Self>, vms: Vec<Vm>) -> usize {
        let mut there: Vec<Sandbox> = vms
            .into_iter()
            .filter_map(|vm| match Record::read(&vm.labels) {
                Ok(record) => Some(Sandbox { vm, record }),
                Err(error) => {
                    tracing::warn!(machine = vm.id, %error, "a machine is left alone");
                    None
                }
            })
            .collect();
        // Of two with one id, the one made later is the one its caller was told of.
        there.sort_by_key(|sandbox| std::cmp::Reverse(sandbox.record.started));
        let taken = there.into_iter().map(|sandbox| async { usize::from(self.take(sandbox).await) });
        // At once: when a gateway starts, nobody is served until the slowest of them has answered.
        futures_util::stream::iter(taken).buffer_unordered(TAKEN_AT_ONCE).fold(0, async |all, one| all + one).await
    }

    /// Whether it was new here.
    async fn take(self: &Arc<Self>, sandbox: Sandbox) -> bool {
        let Sandbox { vm, record } = &sandbox;
        let id = &record.id;
        let its_own = |entry: Arc<Entry>| entry.now().is_some_and(|now| now.vm.id == vm.id);
        if self.entry(id).is_ok_and(its_own) {
            return false;
        }
        // One that is being made has its machine before it is known here, and is looked at the next time.
        let Some(_making) = self.hold(id) else { return false };
        let late = match self.entry(id).map(|entry| entry.now()) {
            // It is ending.
            Ok(None) => return false,
            Ok(Some(now)) if now.vm.id == vm.id => return false,
            Ok(Some(now)) if now.record.started < record.started => {
                tracing::warn!(%id, machine = vm.id, "a sandbox has a second machine, which is left alone");
                return false;
            }
            Ok(Some(_)) => true,
            Err(_) => match self.ended.lock().unwrap_or_else(PoisonError::into_inner).get(id) {
                Some((ended, _)) if *ended == vm.id => return false,
                ended => ended.is_some() || record.ends == OVER,
            },
        };
        if late {
            let removed = self.remove(vm, record).await;
            match &removed {
                Ok(()) => tracing::info!(%id, machine = vm.id, "a machine nobody asks for any more is removed"),
                Err(error) => tracing::warn!(%id, machine = vm.id, %error, "a machine nobody asks for is left for now"),
            }
            return removed.is_ok();
        }
        if vm.phase == Phase::Running {
            match self.introduce_again(&vm.id, record).await {
                Ok(()) => {}
                // It has gone since the list was made.
                Err(Fault::Missing(_)) => return false,
                Err(error) => tracing::warn!(%id, %error, "a sandbox taken over does not answer"),
            }
        }
        self.keep(sandbox);
        true
    }

    /// Removes a machine for good. That it is to go is written down first: one that has stopped and is not yet removed
    /// would otherwise be taken for one that is paused, and nothing ever ends those.
    async fn remove(&self, vm: &Vm, record: &Record) -> Result<(), Fault> {
        let over = Record { ends: OVER, ..record.clone() };
        match self.cluster.label(&vm.id, &self.labels(&over)?).await {
            Ok(()) => self.cluster.destroy(&vm.id).await,
            Err(Fault::Missing(_)) => Ok(()),
            Err(fault) => Err(fault),
        }
    }

    /// Sees what the cluster has of a sandbox now, and whether that is news. Not only this gateway changes it: there are
    /// those who run the cluster, and what a gateway that was killed had asked for. Its turn is held.
    async fn look(&self, entry: &Entry, sandbox: &mut Sandbox) -> Result<bool, Fault> {
        let id = sandbox.record.id.clone();
        let gone = || {
            entry.set(None);
            self.has_ended(&id, &sandbox.vm.id);
            self.drop_entry(&id);
            no_sandbox(&id)
        };
        let vm = match self.cluster.vm(&sandbox.vm.id).await {
            Ok(vm) => vm,
            Err(Fault::Missing(_)) => return Err(gone()),
            Err(fault) => return Err(fault),
        };
        let record = Record::read(&vm.labels).map_err(|error| Fault::Internal(error.to_string()))?;
        if record.ends == OVER {
            self.remove(&vm, &record).await?;
            tracing::info!(%id, "a sandbox that was to go is removed");
            return Err(gone());
        }
        let (phase, was) = (vm.phase, sandbox.vm.phase);
        if phase == was && record == sandbox.record {
            return Ok(false);
        }
        tracing::info!(%id, ?was, is = ?phase, ends = record.ends, "a sandbox was changed by somebody else");
        *sandbox = Sandbox { vm, record };
        if phase == Phase::Running {
            if was != Phase::Running
                && let Err(error) = self.introduce_again(&sandbox.vm.id, &sandbox.record).await
            {
                tracing::warn!(%id, %error, "a sandbox that somebody else woke does not answer");
            }
            self.due.set(&id, sandbox.record.ends);
        }
        entry.set(Some(sandbox.clone()));
        Ok(true)
    }

    /// Lets go of sandboxes whose machines somebody removed, sees those somebody put to sleep, and takes over those that
    /// came late. Answers how much of all that there was.
    pub async fn reconcile(self: &Arc<Self>) -> Result<usize, Fault> {
        let before: Vec<Arc<Entry>> =
            self.known.read().unwrap_or_else(PoisonError::into_inner).values().cloned().collect();
        let vms = self.cluster.vms().await?;
        let there: HashMap<&str, &Vm> = vms.iter().map(|vm| (vm.id.as_str(), vm)).collect();
        let mut news = 0;
        for entry in before {
            // One that is in the middle of a change is looked at the next time.
            let Ok(_turn) = entry.turn.try_lock() else { continue };
            let Some(mut sandbox) = entry.now() else { continue };
            // The list may be older than a change that has just ended, so only a machine asked again tells.
            let same = there.get(sandbox.vm.id.as_str()).is_some_and(|vm| {
                vm.phase == sandbox.vm.phase && Record::read(&vm.labels).is_ok_and(|record| record == sandbox.record)
            });
            if !same {
                match self.look(&entry, &mut sandbox).await {
                    Ok(changed) => news += usize::from(changed),
                    Err(Fault::Missing(_)) => news += 1,
                    Err(fault) => return Err(fault),
                }
            }
        }
        news += self.take_over(vms).await;
        self.ended.lock().unwrap_or_else(PoisonError::into_inner).retain(|_, (_, at)| at.elapsed() < LATE);
        Ok(news)
    }

    /// Ends each sandbox when its time comes, for as long as this is polled.
    pub async fn reap(self: Arc<Self>) {
        loop {
            let (due, next) = self.due.take(clock::now());
            for id in due {
                let this = Arc::clone(&self);
                tokio::spawn(async move { this.expire(&id).await });
            }
            // A time set since the look above has left its mark in `sooner`, and this does not wait.
            match next {
                Some(at) => {
                    let wait = Duration::from_millis(at.saturating_sub(clock::now()));
                    let _ = tokio::time::timeout(wait, self.due.sooner.notified()).await;
                }
                None => self.due.sooner.notified().await,
            }
        }
    }

    async fn expire(&self, id: &SandboxId) {
        let Ok(entry) = self.entry(id) else { return };
        let _turn = entry.turn.lock().await;
        let Some(mut sandbox) = entry.now() else { return };
        if sandbox.vm.phase != Phase::Running || sandbox.record.ends > clock::now() {
            return;
        }
        let done = match self.look(&entry, &mut sandbox).await {
            Err(Fault::Missing(_)) => return,
            Err(fault) => Err(fault),
            Ok(_) if sandbox.vm.phase != Phase::Running => return,
            Ok(_) => match sandbox.record.on_timeout {
                OnTimeout::Kill => self.end(&entry, sandbox).await,
                OnTimeout::Pause => self.rest(&entry, sandbox, true).await,
                OnTimeout::PauseFilesystem => self.rest(&entry, sandbox, false).await,
            },
        };
        if let Err(error) = done {
            tracing::warn!(%id, %error, "a sandbox that is due did not end, and is tried again");
            self.due.set(id, clock::now() + TRY_AGAIN);
        }
    }

    /// Its turn is held.
    async fn end(&self, entry: &Entry, sandbox: Sandbox) -> Result<(), Fault> {
        // Nobody reaches it from here on, whatever the cluster takes to remove it.
        entry.set(None);
        match self.remove(&sandbox.vm, &sandbox.record).await {
            Ok(()) => {
                self.has_ended(&sandbox.record.id, &sandbox.vm.id);
                self.drop_entry(&sandbox.record.id);
                Ok(())
            }
            Err(fault) => {
                entry.set(Some(sandbox));
                Err(fault)
            }
        }
    }

    /// Its turn is held.
    async fn rest(&self, entry: &Entry, mut sandbox: Sandbox, memory: bool) -> Result<(), Fault> {
        if !memory {
            self.put_variables_by(&sandbox).await;
        }
        self.cluster.suspend(&sandbox.vm.id, memory).await?;
        sandbox.vm.phase = if memory { Phase::Asleep } else { Phase::Off };
        entry.set(Some(sandbox));
        Ok(())
    }

    pub async fn points(&self) -> Result<Vec<Point>, Fault> {
        self.cluster.points().await
    }

    async fn source(&self, name: &str) -> Result<Point, Fault> {
        self.cluster
            .points()
            .await?
            .into_iter()
            .filter(|point| matches(point, name))
            // One built again has the name of the one before until that is removed.
            .max_by_key(|point| point.made)
            .ok_or_else(|| Fault::Missing(format!("template '{name}' not found")))
    }

    /// Tells a machine who it is. One that booted has forgotten the variables it had, and is given them back.
    async fn introduce(
        &self,
        vm: &str,
        record: &Record,
        env: Option<&BTreeMap<String, String>>,
        cold: bool,
    ) -> Result<(), Fault> {
        let token = self.keyring.envd_token(&record.id);
        let within = if cold { COLD } else { WARM };
        envd::greet(&*self.cluster, vm, greeting(record, &token, env), within).await?;
        if cold {
            let mut kept = envd::variables_put_by(&*self.cluster, vm, &token).await?;
            if !kept.is_empty() {
                kept.extend(env.into_iter().flatten().map(|(name, value)| (name.clone(), value.clone())));
                envd::greet(&*self.cluster, vm, greeting(record, &token, Some(&kept)), WARM).await?;
            }
            if names(record)?.is_some() {
                self.turn(vm, record).await?;
            }
        }
        Ok(())
    }

    /// The same for a machine whose start or wake another gateway saw to, perhaps not to its end. It is told what it does
    /// not know, and hearing the rest again does no harm.
    async fn introduce_again(&self, vm: &str, record: &Record) -> Result<(), Fault> {
        let token = self.keyring.envd_token(&record.id);
        envd::greet(&*self.cluster, vm, greeting(record, &token, None), WARM).await?;
        let mut kept = envd::variables_put_by(&*self.cluster, vm, &token).await?;
        if !kept.is_empty() {
            // What it has may be newer than what was put by.
            let has = envd::variables(&*self.cluster, vm, &token).await?;
            kept.retain(|name, _| !has.contains_key(name));
            if !kept.is_empty() {
                envd::greet(&*self.cluster, vm, greeting(record, &token, Some(&kept)), WARM).await?;
            }
        }
        // Also when it may reach nothing by name: that may be what was changed last.
        if record.network != NetworkConfig::default() {
            self.turn(vm, record).await?;
        }
        Ok(())
    }

    /// Has a machine send what it may reach by name to the host service, by what its record says of its network. One
    /// that starts from a point or wakes sees to it itself, before it is said to run.
    async fn turn(&self, vm: &str, record: &Record) -> Result<(), Fault> {
        let token = self.keyring.envd_token(&record.id);
        let turns = names(record)?.map(|exit| exit.text()).unwrap_or_default();
        let env = BTreeMap::from([("SANDBAR_TURNS".to_owned(), turns)]);
        let text = format!("{AGENT} turns \"$SANDBAR_TURNS\"");
        let command = Command { text: &text, user: "root", workdir: Some("/"), env: &env, token: Some(&token) };
        match tokio::time::timeout(WARM, process::finish(&*self.cluster, vm, &command)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(fault)) => Err(Fault::Internal(format!("what is allowed by name is not reached: {fault}"))),
            Err(_) => Err(Fault::Unavailable("what is allowed by name was not turned in time".to_owned())),
        }
    }

    /// A sandbox that does not answer is let go of all the same: it would otherwise never end.
    async fn put_variables_by(&self, sandbox: &Sandbox) {
        let token = self.keyring.envd_token(&sandbox.record.id);
        if let Err(error) = envd::put_variables_by(&*self.cluster, &sandbox.vm.id, &token).await {
            tracing::warn!(id = %sandbox.record.id, %error, "a sandbox loses its variables with its memory");
        }
    }

    /// Starts a machine and gives it its identity. Until envd has its own token nobody else is told of it. Its id is
    /// held.
    async fn start(
        &self,
        spawn: Spawn,
        record: Record,
        env: Option<&BTreeMap<String, String>>,
    ) -> Result<Sandbox, Fault> {
        let (cold, began) = (spawn.cold, Instant::now());
        let vm = self.cluster.spawn(spawn).await.inspect_err(|_| self.has_ended(&record.id, ""))?;
        let spawned = began.elapsed();
        if let Err(fault) = self.introduce(&vm.id, &record, env, cold).await {
            match self.remove(&vm, &record).await {
                Ok(()) => self.has_ended(&record.id, &vm.id),
                Err(error) => {
                    tracing::warn!(id = %record.id, %error, "a sandbox that did not start is left");
                    // It is reaped like any other.
                    self.keep(Sandbox { vm, record: Record { ends: OVER, on_timeout: OnTimeout::Kill, ..record } });
                }
            }
            return Err(fault);
        }
        let greeted = began.elapsed().saturating_sub(spawned);
        tracing::info!(id = %record.id, machine_ms = spawned.as_millis(), envd_ms = greeted.as_millis(), cold, "started");
        let sandbox = Sandbox { vm, record };
        self.keep(sandbox.clone());
        Ok(sandbox)
    }

    pub async fn create(self: &Arc<Self>, new: New) -> Result<Sandbox, Fault> {
        let this = Arc::clone(self);
        to_the_end(async move {
            // A request sent again finds its sandbox even when the template has gone meanwhile.
            let source = this.source(&new.template).await;
            let id = new.once.as_ref().map_or_else(SandboxId::random, |once| this.keyring.id_for(&once.key));
            let _making = this.hold(&id).ok_or_else(|| {
                Fault::InProgress("a request with this idempotency key is in progress".to_owned())
            })?;
            if let Some(once) = &new.once {
                let env = source.as_ref().map_or_else(|_| Ok(new.env.clone()), |point| variables(point, &new))?;
                if let Some(sandbox) = this.made_before(&id, once, &env).await? {
                    return Ok(sandbox);
                }
            }
            let source = source?;
            let was = source.id.clone();
            match this.make(&new, id.clone(), source).await {
                // A template that was built again just now has its next build in place before the one before goes.
                Err(Fault::Missing(why)) => match this.source(&new.template).await? {
                    now if now.id == was => Err(Fault::Missing(why)),
                    now => {
                        tracing::info!(%id, why, "a template was built again meanwhile, and its sandbox is of the new one");
                        this.make(&new, id, now).await
                    }
                },
                made => made,
            }
        })
        .await
    }

    async fn make(&self, new: &New, id: SandboxId, source: Point) -> Result<Sandbox, Fault> {
        let egress = Egress::plan(&new.network, new.internet).map_err(unfit)?;
        if new.cpus.is_some_and(|cpus| cpus != source.cpus)
            || new.memory_mb.is_some_and(|memory| memory != source.memory_mb)
        {
            return Err(Fault::Invalid(format!(
                "template '{}' has a fixed size of {} CPUs and {} MB",
                new.template, source.cpus, source.memory_mb
            )));
        }
        let context = Context::get(&source.labels).map_err(unfit)?;
        let started = clock::now();
        let record = Record {
            id,
            template: told(&source, TEMPLATE).to_owned(),
            alias: source.labels.get(ALIAS).cloned(),
            started,
            ends: started.saturating_add(new.timeout),
            on_timeout: new.on_timeout,
            auto_resume: new.auto_resume,
            timeout: new.timeout,
            request: new.once.as_ref().map(|once| once.request.clone()),
            network: new.network.clone(),
            internet: new.internet,
            envd: told(&source, ENVD).to_owned(),
            disk_mb: told(&source, DISK).parse().unwrap_or(0),
            user: context.user,
            workdir: context.workdir,
            metadata: new.metadata.clone(),
        };
        let labels = self.labels(&record)?;
        let env = variables(&source, new)?;
        let cold = source.labels.contains_key(COLD_START);
        self.start(Spawn { point: source.id, cold, size: None, labels, egress }, record, Some(&env)).await
    }

    async fn made_before(
        &self,
        id: &SandboxId,
        once: &Once,
        env: &BTreeMap<String, String>,
    ) -> Result<Option<Sandbox>, Fault> {
        let Ok(sandbox) = self.get(id) else { return Ok(None) };
        if !sandbox.record.request.as_ref().is_some_and(|request| same(request, &once.request)) {
            return Err(Fault::Mismatch("another request had this idempotency key".to_owned()));
        }
        // A gateway that ended in the middle of the first request may have left it without its variables.
        if sandbox.vm.phase == Phase::Running {
            let token = self.keyring.envd_token(id);
            let greeting = greeting(&sandbox.record, &token, Some(env));
            envd::greet(&*self.cluster, &sandbox.vm.id, greeting, WARM).await?;
        }
        Ok(Some(sandbox))
    }

    /// Has the turn of a sandbox, runs the change, and gives it the sandbox as it is by then.
    async fn change<T, F>(
        self: &Arc<Self>,
        id: &SandboxId,
        change: impl FnOnce(Arc<Self>, Arc<Entry>, Sandbox) -> F + Send + 'static,
    ) -> Result<T, Fault>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, Fault>> + Send,
    {
        let (this, entry, id) = (Arc::clone(self), self.entry(id)?, id.clone());
        to_the_end(async move {
            let _turn = entry.turn.lock().await;
            let mut sandbox = entry.now().ok_or_else(|| no_sandbox(&id))?;
            this.look(&entry, &mut sandbox).await?;
            change(this, Arc::clone(&entry), sandbox).await
        })
        .await
    }

    pub async fn kill(self: &Arc<Self>, id: &SandboxId) -> Result<(), Fault> {
        self.change(id, |this, entry, sandbox| async move { this.end(&entry, sandbox).await }).await
    }

    pub async fn pause(self: &Arc<Self>, id: &SandboxId, memory: bool) -> Result<(), Fault> {
        self.change(id, move |this, entry, sandbox| async move {
            if sandbox.vm.phase != Phase::Running {
                return Err(Fault::Conflict(format!("Sandbox {} is already paused", sandbox.record.id)));
            }
            this.rest(&entry, sandbox, memory).await
        })
        .await
    }

    async fn put(&self, sandbox: &mut Sandbox, record: Record) -> Result<(), Fault> {
        self.cluster.label(&sandbox.vm.id, &self.labels(&record)?).await?;
        sandbox.record = record;
        Ok(())
    }

    /// Answers the sandbox, running, and whether this is what woke it. One that runs already is never cut short.
    pub async fn connect(self: &Arc<Self>, id: &SandboxId, timeout: u64) -> Result<(Sandbox, bool), Fault> {
        self.change(id, move |this, entry, mut sandbox| async move {
            let ends = clock::now().saturating_add(timeout);
            let slept = sandbox.vm.phase;
            if slept == Phase::Running {
                if ends > sandbox.record.ends {
                    let record = Record { ends, timeout, ..sandbox.record.clone() };
                    this.put(&mut sandbox, record).await?;
                    this.due.set(&sandbox.record.id, ends);
                    entry.set(Some(sandbox.clone()));
                }
                return Ok((sandbox, false));
            }
            // First its time and then its waking: a gateway that ends in between must not leave one that runs and is
            // long due.
            let record = Record { ends, timeout, ..sandbox.record.clone() };
            this.put(&mut sandbox, record).await?;
            sandbox.vm = this.cluster.resume(&sandbox.vm.id).await?;
            let cold = slept == Phase::Off;
            if let Err(fault) = this.introduce(&sandbox.vm.id, &sandbox.record, None, cold).await {
                // An envd that booted again and was given no token would serve anybody.
                if let Err(error) = this.cluster.suspend(&sandbox.vm.id, slept == Phase::Asleep).await {
                    tracing::warn!(id = %sandbox.record.id, %error, "a sandbox that woke badly runs on");
                }
                return Err(fault);
            }
            this.due.set(&sandbox.record.id, sandbox.record.ends);
            entry.set(Some(sandbox.clone()));
            Ok((sandbox, true))
        })
        .await
    }

    /// The sandbox running, for traffic that came for it: one that sleeps is woken when it was made so. None when it
    /// is gone, or sleeps and is not to be woken by just anybody.
    pub async fn awake(self: &Arc<Self>, id: &SandboxId) -> Result<Option<Sandbox>, Fault> {
        let Ok(sandbox) = self.get(id) else { return Ok(None) };
        match sandbox.vm.phase {
            Phase::Running => Ok(Some(sandbox)),
            Phase::Asleep if sandbox.record.auto_resume => {
                let timeout = sandbox.record.timeout.max(WOKEN);
                self.connect(id, timeout).await.map(|(sandbox, _)| Some(sandbox))
            }
            Phase::Asleep | Phase::Off => Ok(None),
        }
    }

    /// Ends the sandbox this long from now. `longer` only ever puts its end off.
    pub async fn set_timeout(self: &Arc<Self>, id: &SandboxId, timeout: u64, longer: bool) -> Result<(), Fault> {
        self.change(id, move |this, entry, mut sandbox| async move {
            if sandbox.vm.phase != Phase::Running {
                return Err(Fault::Conflict(format!("Sandbox {} is paused", sandbox.record.id)));
            }
            let ends = clock::now().saturating_add(timeout);
            if longer && ends <= sandbox.record.ends {
                return Ok(());
            }
            let record = Record { ends, timeout, ..sandbox.record.clone() };
            this.put(&mut sandbox, record).await?;
            let id = sandbox.record.id.clone();
            entry.set(Some(sandbox));
            this.due.set(&id, ends);
            Ok(())
        })
        .await
    }

    pub async fn set_network(
        self: &Arc<Self>,
        id: &SandboxId,
        network: NetworkConfig,
        internet: Option<bool>,
    ) -> Result<(), Fault> {
        let egress = Egress::plan(&network, internet).map_err(unfit)?;
        self.change(id, move |this, entry, mut sandbox| async move {
            let network = sandbox.record.network.clone().updated(network);
            let record = Record { internet, network, ..sandbox.record.clone() };
            // One whose record would not fit is refused before its egress changes.
            this.labels(&record)?;
            this.cluster.egress(&sandbox.vm.id, &egress).await?;
            sandbox.vm.egress = egress;
            let named = names(&sandbox.record)?.is_some() || names(&record)?.is_some();
            let mut done = this.put(&mut sandbox, record).await;
            if done.is_ok() && named && sandbox.vm.phase == Phase::Running {
                done = this.turn(&sandbox.vm.id, &sandbox.record).await;
            }
            entry.set(Some(sandbox));
            done
        })
        .await
    }

    /// One capture, and as many sandboxes from it. The source is held still only while its memory is marked.
    pub async fn fork(
        self: &Arc<Self>,
        id: &SandboxId,
        count: usize,
        timeout: u64,
    ) -> Result<Vec<Result<Sandbox, Fault>>, Fault> {
        let (source, point) = self
            .change(id, |this, _, sandbox| async move {
                if sandbox.vm.phase != Phase::Running {
                    return Err(Fault::Conflict(format!("Sandbox {} is paused", sandbox.record.id)));
                }
                let labels = Labels::from([
                    (OWNER.to_owned(), PIECE.to_owned()),
                    (ID.to_owned(), sandbox.record.id.to_string()),
                ]);
                let point = this.cluster.capture(&sandbox.vm.id, &labels).await?;
                Ok((sandbox, point))
            })
            .await?;
        let this = Arc::clone(self);
        to_the_end(async move {
            let forks = futures_util::stream::iter(0..count)
                .map(|_| {
                    let started = clock::now();
                    let record = Record {
                        id: SandboxId::random(),
                        started,
                        ends: started.saturating_add(timeout),
                        timeout,
                        request: None,
                        ..source.record.clone()
                    };
                    let (this, point, egress) = (&this, point.clone(), source.vm.egress.clone());
                    async move {
                        let _making = this.hold(&record.id);
                        let labels = this.labels(&record)?;
                        this.start(Spawn { point, cold: false, size: None, labels, egress }, record, None).await
                    }
                })
                .buffered(FORKS_AT_ONCE)
                .collect()
                .await;
            // Machines keep what they share with a point that is removed.
            if let Err(error) = this.cluster.forget(&point).await {
                tracing::warn!(point, %error, "a fork's point is left for the sweep");
            }
            Ok(forks)
        })
        .await
    }

    /// Takes a snapshot, and answers its id. One of a name that is taken replaces the one before, under its id.
    pub async fn snapshot(
        self: &Arc<Self>,
        id: &SandboxId,
        name: Option<String>,
        memory: bool,
    ) -> Result<(String, Option<String>), Fault> {
        self.change(id, move |this, _, sandbox| async move {
            if sandbox.vm.phase != Phase::Running {
                return Err(Fault::Conflict(format!("Sandbox {} is paused", sandbox.record.id)));
            }
            let name = name.map(|name| untagged(&name).to_owned()).filter(|name| !name.is_empty());
            let before: Vec<Point> = match &name {
                Some(name) => {
                    let points = this.cluster.points().await?;
                    points.into_iter().filter(|point| told(point, ALIAS) == name).collect()
                }
                None => Vec::new(),
            };
            if before.iter().any(|point| is_kind(point, TEMPLATES)) {
                return Err(Fault::Conflict("a template has this name".to_owned()));
            }
            let snapshot = before
                .first()
                .map_or_else(|| SandboxId::random().to_string(), |point| told(point, TEMPLATE).to_owned());
            let mut labels = Labels::from([
                (OWNER.to_owned(), SNAPSHOTS.to_owned()),
                (TEMPLATE.to_owned(), snapshot.clone()),
                (ID.to_owned(), sandbox.record.id.to_string()),
                (ENVD.to_owned(), sandbox.record.envd.clone()),
                (DISK.to_owned(), sandbox.record.disk_mb.to_string()),
            ]);
            if let Some(name) = &name {
                labels.insert(ALIAS.to_owned(), name.clone());
            }
            // The start command's work is in the snapshot already, so nothing built on one runs it again.
            let context = Context {
                user: sandbox.record.user.clone(),
                workdir: sandbox.record.workdir.clone(),
                ..Context::default()
            };
            context.put(&mut labels).map_err(unfit)?;
            if !memory {
                labels.insert(COLD_START.to_owned(), "true".to_owned());
                this.put_variables_by(&sandbox).await;
            }
            this.cluster.capture(&sandbox.vm.id, &labels).await?;
            for point in before {
                if let Err(error) = this.cluster.forget(&point.id).await {
                    tracing::warn!(point = point.id, %error, "an older snapshot is left");
                }
            }
            Ok((snapshot, name))
        })
        .await
    }

    pub async fn snapshots(&self) -> Result<Vec<Point>, Fault> {
        Ok(self.cluster.points().await?.into_iter().filter(|point| is_kind(point, SNAPSHOTS)).collect())
    }

    /// Removes a template or a snapshot. Sandboxes made from it keep running.
    pub async fn forget(&self, name: &str) -> Result<(), Fault> {
        let wanted = untagged(name);
        let mut points = self.cluster.points().await?;
        points.retain(|point| {
            (is_kind(point, TEMPLATES) || is_kind(point, SNAPSHOTS))
                && (told(point, TEMPLATE) == wanted || told(point, ALIAS) == wanted)
        });
        if points.is_empty() {
            return Err(Fault::Missing(format!("template '{name}' not found")));
        }
        for point in points {
            self.cluster.forget(&point.id).await?;
        }
        Ok(())
    }

    pub async fn metrics(&self, id: &SandboxId) -> Result<Option<Metrics>, Fault> {
        let sandbox = self.get(id)?;
        if sandbox.vm.phase != Phase::Running {
            return Ok(None);
        }
        envd::metrics(&*self.cluster, &sandbox.vm.id, &self.keyring.envd_token(id)).await.map(Some)
    }

    /// Connects to a port of a sandbox that runs.
    pub async fn dial(&self, sandbox: &Sandbox, port: u16) -> Result<Box<dyn Io>, Fault> {
        let vm = &sandbox.vm;
        let at_address = vm.address.clone().map(To::Address);
        if port != envd::PORT && !sandbox.record.network.loopback() {
            let to = at_address.ok_or_else(|| Fault::Unavailable("the sandbox has no address".to_owned()))?;
            return self.cluster.dial(&vm.id, &to, port).await;
        }
        // Most servers listen on every address or on loopback alone, and are reached here at once.
        match (self.cluster.dial(&vm.id, &To::Loopback, port).await, at_address) {
            (Err(Fault::Unavailable(_)), Some(to)) => self.cluster.dial(&vm.id, &to, port).await,
            (dialed, _) => dialed,
        }
    }

    pub async fn sweep(&self) -> Result<usize, Fault> {
        self.cluster.sweep().await
    }
}
