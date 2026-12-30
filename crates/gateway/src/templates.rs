//! Templates, built step by step. A template is a point, and so is each layer it is built on.
//!
//! * A build runs in a machine. After a step that took a while a point is taken of the machine, named by a hash of all
//!   that led to it. The next build that starts the same way goes on from the last such point, with the memory it had,
//!   so what a layer saves is the running of the steps and the boot as well.
//! * Points share what they have in common, so a layer costs what its steps changed.
//! * A finished template is one more point, taken once the start command is ready: a sandbox of it starts with the
//!   template's server already up.
//! * The cluster holds every template, tag and layer, as points and their labels. What is kept here is how the builds
//!   of now are doing, and a gateway that restarts loses only those. Built again, they go on from their layers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use sandbar_core::identity::{build_id, template_id};
use sandbar_core::record::{ALIAS, DISK, ENDS, ENVD, ID, OWNER, TEMPLATE};
use sandbar_core::template::{DEFAULT_TAG, has_tag, is_name, is_tag, layer, name_and_tag, tag, tags, untag};
use sandbar_core::{Context, Egress, Labels};

use crate::clock;
use crate::cluster::{Build, Cluster, Fault, Point, SignIn, Spawn, Vm};
use crate::envd::{self, Greeting};
use crate::files::Files;
use crate::sandboxes::{COLD, WARM, is_kind, to_the_end, told};
use crate::steps::{Bench, Level, Log, Step};

pub const TEMPLATES: &str = "template";
pub const SNAPSHOTS: &str = "snapshot";
const LAYERS: &str = "layer";
const BUILDER: &str = "builder";
/// The build a template's point came of.
pub const BUILD: &str = "sandbar.build";
const LAYER: &str = "sandbar.layer";
const USED: &str = "sandbar.used";

const LONGEST: Duration = Duration::from_secs(3_600);
/// A step quicker than this is run again rather than kept: taking a point takes about as long.
const WORTH_KEEPING: Duration = Duration::from_millis(700);
const LAYERS_KEPT: u64 = 7 * 24 * 3_600_000;
const JOBS_KEPT: u64 = 24 * 3_600_000;
/// How old the mark of a layer's last use may be before it is written again.
const MARK_AGAIN: u64 = 3_600_000;
const BASE: &str = "base";
const FINALIZE: &str = "finalize";

#[derive(Clone, Debug)]
pub enum From {
    Image(String, Option<SignIn>),
    Template(String),
}

#[derive(Clone, Debug)]
pub struct Recipe {
    pub from: From,
    /// Leave out every layer there is.
    pub force: bool,
    pub steps: Vec<Step>,
    pub start: Option<String>,
    pub ready: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct Size {
    pub cpus: u32,
    pub memory_mb: u64,
    /// The least its disk has.
    pub disk_mb: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Waiting,
    Building,
    Ready,
    /// The step it failed at, and why.
    Failed(String, String),
}

/// A build that was asked for.
pub struct Job {
    pub id: String,
    pub template: String,
    pub name: String,
    pub tags: Vec<String>,
    pub size: Size,
    pub made: u64,
    pub log: Log,
    state: RwLock<State>,
}

impl Job {
    pub fn state(&self) -> State {
        self.state.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set(&self, state: State) {
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = state;
    }

    /// Goes from waiting to building. Only one caller ever does that.
    fn begin(&self) -> bool {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let waits = *state == State::Waiting;
        if waits {
            *state = State::Building;
        }
        waits
    }
}

/// A machine to build in, and where the steps behind it left off.
struct Started {
    vm: Vm,
    done: usize,
    context: Context,
    version: String,
}

struct Failed {
    step: String,
    fault: Fault,
}

fn at(step: impl Into<String>) -> impl FnOnce(Fault) -> Failed {
    let step = step.into();
    move |fault| Failed { step, fault }
}

fn unfit(error: impl std::fmt::Display) -> Fault {
    Fault::Invalid(error.to_string())
}

pub struct Templates {
    cluster: Arc<dyn Cluster>,
    pub files: Files,
    jobs: Mutex<HashMap<String, Arc<Job>>>,
    /// Held while tags move, so that each is on one build.
    tagging: tokio::sync::Mutex<()>,
}

/// A template or a snapshot by its id or its name, and by its tag when it is a template.
pub fn matches(point: &Point, wanted: &str) -> bool {
    let (name, wanted_tag) = name_and_tag(wanted);
    let wanted_tag = wanted_tag.unwrap_or(DEFAULT_TAG);
    let named = told(point, TEMPLATE) == name || told(point, ALIAS) == name;
    // A snapshot has one build, and the tag its clients call the default.
    named
        && ((is_kind(point, SNAPSHOTS) && wanted_tag == DEFAULT_TAG)
            || (is_kind(point, TEMPLATES) && has_tag(&point.labels, wanted_tag)))
}

impl Templates {
    pub fn new(cluster: Arc<dyn Cluster>, files: Files) -> Arc<Self> {
        Arc::new(Self { cluster, files, jobs: Mutex::default(), tagging: tokio::sync::Mutex::default() })
    }

    async fn kind(&self, kind: &str) -> Result<Vec<Point>, Fault> {
        Ok(self.cluster.points().await?.into_iter().filter(|point| is_kind(point, kind)).collect())
    }

    /// Every template's builds, the newest first.
    pub async fn all(&self) -> Result<Vec<Vec<Point>>, Fault> {
        let mut found: BTreeMap<String, Vec<Point>> = BTreeMap::new();
        for point in self.kind(TEMPLATES).await? {
            found.entry(told(&point, TEMPLATE).to_owned()).or_default().push(point);
        }
        let mut found: Vec<_> = found.into_values().collect();
        for builds in &mut found {
            builds.sort_by_key(|point| std::cmp::Reverse(point.made));
        }
        Ok(found)
    }

    /// One template's builds, the newest first, by its id or its name.
    pub async fn builds(&self, wanted: &str) -> Result<Vec<Point>, Fault> {
        let (name, wanted_tag) = name_and_tag(wanted);
        self.all()
            .await?
            .into_iter()
            .find(|builds| {
                builds.iter().any(|point| {
                    (told(point, TEMPLATE) == name || told(point, ALIAS) == name)
                        && wanted_tag.is_none_or(|tag| has_tag(&point.labels, tag))
                })
            })
            .ok_or_else(|| Fault::Missing(format!("template '{wanted}' not found")))
    }

    /// Takes a build on. It waits for its recipe, and for the files its SDK uploads meanwhile.
    pub async fn ask(&self, wanted: &str, more: &[String], size: Size) -> Result<Arc<Job>, Fault> {
        let (name, with) = name_and_tag(wanted);
        if !is_name(name) {
            return Err(Fault::Invalid(
                "a template's name has 1 to 128 lowercase letters, digits, hyphens and underscores".to_owned(),
            ));
        }
        let mut tags: Vec<String> = with.map(str::to_owned).into_iter().chain(more.iter().cloned()).collect();
        if tags.is_empty() {
            tags.push(DEFAULT_TAG.to_owned());
        }
        check(&tags)?;
        if !(1..=64).contains(&size.cpus) || !(128..=1_048_576).contains(&size.memory_mb) {
            return Err(Fault::Invalid("a sandbox has 1 to 64 CPUs and 128 MiB of memory or more".to_owned()));
        }
        let points = self.cluster.points().await?;
        let of_name = points.iter().filter(|point| told(point, ALIAS) == name);
        if of_name.clone().any(|point| is_kind(point, SNAPSHOTS)) {
            return Err(Fault::Conflict("a snapshot has this name".to_owned()));
        }
        let before = of_name.clone().find(|point| is_kind(point, TEMPLATES));
        let job = Arc::new(Job {
            id: build_id(),
            template: before.map_or_else(|| template_id(name), |point| told(point, TEMPLATE).to_owned()),
            name: name.to_owned(),
            tags,
            size,
            made: clock::now(),
            log: Log::default(),
            state: RwLock::new(State::Waiting),
        });
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner).insert(job.id.clone(), Arc::clone(&job));
        Ok(job)
    }

    pub fn job(&self, template: &str, build: &str) -> Result<Arc<Job>, Fault> {
        let jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        jobs.get(build)
            .filter(|job| job.template == template || job.name == template)
            .cloned()
            .ok_or_else(|| Fault::Missing(format!("build '{build}' of template '{template}' not found")))
    }

    /// Gives a build its recipe, and lets it run. How it does is in the job.
    pub fn start(self: &Arc<Self>, job: Arc<Job>, recipe: Recipe) -> Result<tokio::task::JoinHandle<()>, Fault> {
        if !job.begin() {
            return Err(Fault::Conflict(format!("build '{}' has started already", job.id)));
        }
        let this = Arc::clone(self);
        Ok(tokio::spawn(async move {
            let work = {
                let (this, job) = (Arc::clone(&this), Arc::clone(&job));
                // In a task of its own: a build that panics has failed like any other.
                to_the_end(async move { Ok(this.build(&job, &recipe).await) })
            };
            let done = work.await.unwrap_or_else(|fault| Err(at(FINALIZE)(fault)));
            job.set(match done {
                Ok(()) => State::Ready,
                Err(Failed { step, fault }) => {
                    job.log.say(&step, Level::Error, &fault.to_string());
                    tracing::info!(build = job.id, name = job.name, step, %fault, "a build failed");
                    State::Failed(step, fault.to_string())
                }
            });
        }))
    }

    async fn build(&self, job: &Job, recipe: &Recipe) -> Result<(), Failed> {
        let began = Instant::now();
        let (names, parent) = self.plan(job, recipe).await.map_err(at(BASE))?;
        let labels = Labels::from([
            (OWNER.to_owned(), BUILDER.to_owned()),
            (ID.to_owned(), job.id.clone()),
            // One whose gateway ended is removed by then.
            (ENDS.to_owned(), (clock::now() + 2 * millis(LONGEST)).to_string()),
        ]);
        let mut tries = 0;
        let started = loop {
            let kept = self.deepest(recipe, &names).await.map_err(at(BASE))?;
            let on_a_layer = kept.is_some();
            match self.machine(job, recipe, kept, parent.clone(), &labels).await {
                // Another build made the layer anew just now, and the one that was found has gone.
                Err(Fault::Missing(why)) if on_a_layer && tries < 3 => {
                    tries += 1;
                    tracing::info!(build = job.id, why, "a layer went while a build began on it, which looks again");
                }
                made => break made.map_err(at(BASE))?,
            }
        };
        let (vm, done) = (started.vm.clone(), started.done);
        let work = self.work(job, recipe, &names, started);
        let result = match tokio::time::timeout(LONGEST, work).await {
            Ok(result) => result,
            Err(_) => Err(at(FINALIZE)(Fault::Invalid(format!("not built within {} s", LONGEST.as_secs())))),
        };
        if let Err(error) = self.cluster.destroy(&vm.id).await {
            tracing::warn!(machine = vm.id, %error, "a template's builder is left for the sweep");
        }
        if result.is_ok() {
            let (steps, ms) = (recipe.steps.len(), began.elapsed().as_millis());
            job.log.say(FINALIZE, Level::Info, &format!("Built {}:{} in {ms} ms", job.name, job.tags.join(",")));
            tracing::info!(build = job.id, name = job.name, steps, cached = done, ms, "built");
        }
        result
    }

    /// The names of the base and of every layer above it, and the template it is built on, if it is built on one.
    async fn plan(&self, job: &Job, recipe: &Recipe) -> Result<(Vec<String>, Option<Point>), Fault> {
        let Size { cpus, memory_mb, disk_mb } = job.size;
        // A layer has envd in its memory, so a gateway of another version, which may bring another, makes its own.
        let size = format!("{} {cpus} {memory_mb} {disk_mb}", env!("CARGO_PKG_VERSION"));
        let (first, parent) = match &recipe.from {
            From::Image(image, _) => (layer("image", &[image, &size]), None),
            From::Template(name) => {
                let points = self.cluster.points().await?;
                let parent = points.into_iter().filter(|point| matches(point, name)).max_by_key(|point| point.made);
                let parent = parent.ok_or_else(|| Fault::Missing(format!("template '{name}' not found")))?;
                (layer("template", &[&parent.id, &size]), Some(parent))
            }
        };
        let mut names = vec![first];
        for step in &recipe.steps {
            let mut parts = vec![step.kind.as_str(), step.files.as_deref().unwrap_or("")];
            parts.extend(step.args.iter().map(String::as_str));
            let name = layer(names.last().map_or("", String::as_str), &parts);
            names.push(name);
        }
        Ok((names, parent))
    }

    /// The last layer there is of these, and how many steps it has behind it. None beyond a step that is forced.
    async fn deepest(&self, recipe: &Recipe, names: &[String]) -> Result<Option<(Point, usize)>, Fault> {
        if recipe.force {
            return Ok(None);
        }
        let forced = recipe.steps.iter().position(|step| step.force).unwrap_or(recipe.steps.len());
        let mut layers = self.kind(LAYERS).await?;
        // Of two of one name the newer, which is the one the sweep leaves.
        layers.sort_by_key(|point| point.made);
        let mut layers: HashMap<String, Point> =
            layers.into_iter().map(|point| (told(&point, LAYER).to_owned(), point)).collect();
        let deepest = names.iter().enumerate().take(forced + 1).rev().find(|(_, name)| layers.contains_key(*name));
        let Some((done, name)) = deepest else { return Ok(None) };
        Ok(layers.remove(name).map(|point| (point, done)))
    }

    async fn machine(
        &self,
        job: &Job,
        recipe: &Recipe,
        kept: Option<(Point, usize)>,
        parent: Option<Point>,
        labels: &Labels,
    ) -> Result<Started, Fault> {
        let say = |message: String| job.log.say(BASE, Level::Info, &message);
        let from = |point: &Point, cold| Spawn {
            point: point.id.clone(),
            cold,
            size: cold.then_some((job.size.cpus, job.size.memory_mb)),
            labels: labels.clone(),
            egress: Egress::Everything,
        };
        let began = Instant::now();
        let (vm, done, context, within) = if let Some((point, done)) = kept {
            let vm = self.cluster.spawn(from(&point, false)).await?;
            for (step, number) in recipe.steps.iter().take(done).zip(1..) {
                job.log.say(&format!("{number}"), Level::Info, &format!("CACHED {step}"));
            }
            self.mark(&point).await;
            (vm, done, Context::get(&point.labels).map_err(unfit)?, WARM)
        } else if let Some(parent) = parent {
            // It boots, so that it has the size it is given, and the parent's start command does not run in it twice.
            say(format!("FROM template {}", told(&parent, ALIAS)));
            (self.cluster.spawn(from(&parent, true)).await?, 0, Context::get(&parent.labels).map_err(unfit)?, COLD)
        } else {
            let From::Image(image, sign_in) = &recipe.from else {
                return Err(Fault::Internal("there is nothing to build on".to_owned()));
            };
            say(format!("FROM {image}"));
            let Size { cpus, memory_mb, disk_mb } = job.size;
            let build = Build { image: image.clone(), sign_in: sign_in.clone(), cpus, memory_mb, disk_mb };
            (self.cluster.boot(build, labels).await?, 0, Context::default(), COLD)
        };
        // No token: the first of a sandbox's own is then the first envd ever has.
        match envd::greet(&*self.cluster, &vm.id, Greeting::default(), within).await {
            Ok(version) => {
                say(format!("A machine is up in {} ms", began.elapsed().as_millis()));
                Ok(Started { vm, done, context, version })
            }
            Err(fault) => {
                if let Err(error) = self.cluster.destroy(&vm.id).await {
                    tracing::warn!(machine = vm.id, %error, "a template's builder is left for the sweep");
                }
                Err(fault)
            }
        }
    }

    async fn work(&self, job: &Job, recipe: &Recipe, names: &[String], started: Started) -> Result<(), Failed> {
        let Started { vm, done, mut context, version } = started;
        let mut bench = Bench { cluster: &*self.cluster, vm: &vm.id, log: &job.log, step: BASE.to_owned() };
        // An image that was fetched and booted is always worth a layer.
        if done == 0 && matches!(recipe.from, From::Image(..)) {
            self.keep(&vm, &names[0], &context, &version).await.map_err(at(BASE))?;
        }
        // The time since the last layer, all of which one more saves.
        let mut unkept = Duration::ZERO;
        for (index, step) in recipe.steps.iter().enumerate().skip(done) {
            bench.step = (index + 1).to_string();
            job.log.say(&bench.step, Level::Info, &format!("[{}/{}] {step}", index + 1, recipe.steps.len()));
            let began = Instant::now();
            bench.run_step(step, &mut context, &self.files).await.map_err(at(bench.step.clone()))?;
            unkept += began.elapsed();
            if unkept >= WORTH_KEEPING {
                self.keep(&vm, &names[index + 1], &context, &version).await.map_err(at(bench.step.clone()))?;
                unkept = Duration::ZERO;
            }
        }
        bench.step = FINALIZE.to_owned();
        self.finish(job, recipe, &bench, &vm, context, version).await.map_err(at(FINALIZE))
    }

    async fn finish(
        &self,
        job: &Job,
        recipe: &Recipe,
        bench: &Bench<'_>,
        vm: &Vm,
        mut context: Context,
        version: String,
    ) -> Result<(), Fault> {
        if recipe.start.is_some() || recipe.ready.is_some() {
            context.start.clone_from(&recipe.start);
            context.ready.clone_from(&recipe.ready);
        }
        // What its sandboxes' commands have when they say nothing else is in envd's memory from here on.
        let greeting = Greeting {
            token: None,
            env: Some(&context.env),
            user: Some(&context.user),
            workdir: context.workdir.as_deref(),
        };
        envd::greet(&*self.cluster, &vm.id, greeting, WARM).await?;
        bench.settle(&context).await?;
        let disk = envd::metrics(&*self.cluster, &vm.id, "").await.map_or(0, |now| now.disk_total);
        let mut labels = Labels::from([
            (OWNER.to_owned(), TEMPLATES.to_owned()),
            (TEMPLATE.to_owned(), job.template.clone()),
            (ALIAS.to_owned(), job.name.clone()),
            (BUILD.to_owned(), job.id.clone()),
            (ENVD.to_owned(), version),
            (DISK.to_owned(), (disk / (1024 * 1024)).to_string()),
        ]);
        context.put(&mut labels).map_err(unfit)?;
        for name in &job.tags {
            tag(&mut labels, name);
        }
        let _tagging = self.tagging.lock().await;
        let point = self.cluster.capture(&vm.id, &labels).await?;
        // Until this is through both have the tags, and the newer is the one that is found.
        self.take(&job.template, &point, &job.tags).await
    }

    /// Takes tags off every build of a template but one. A build without a tag can be asked for by nobody, and goes.
    async fn take(&self, template: &str, but: &str, names: &[String]) -> Result<(), Fault> {
        for mut point in self.kind(TEMPLATES).await? {
            if told(&point, TEMPLATE) != template || point.id == but {
                continue;
            }
            let taken = names.iter().filter(|name| untag(&mut point.labels, name)).count();
            if taken > 0 {
                self.settle_tags(&point).await?;
            }
        }
        Ok(())
    }

    async fn settle_tags(&self, point: &Point) -> Result<(), Fault> {
        if tags(&point.labels).next().is_none() {
            return self.cluster.forget(&point.id).await;
        }
        self.cluster.relabel(&point.id, &point.labels).await
    }

    async fn keep(&self, vm: &Vm, name: &str, context: &Context, version: &str) -> Result<(), Fault> {
        let mut labels = Labels::from([
            (OWNER.to_owned(), LAYERS.to_owned()),
            (LAYER.to_owned(), name.to_owned()),
            (ENVD.to_owned(), version.to_owned()),
            (USED.to_owned(), clock::now().to_string()),
        ]);
        context.put(&mut labels).map_err(unfit)?;
        let made = self.cluster.capture(&vm.id, &labels).await?;
        // A build that leaves out the layers there are makes them again. The memory and the disk in the one before are of
        // no more use, and would take the pool's room until the sweep.
        for point in self.kind(LAYERS).await? {
            if told(&point, LAYER) == name
                && point.id != made
                && let Err(error) = self.cluster.forget(&point.id).await
            {
                tracing::debug!(point = point.id, %error, "a layer that was replaced is left for the sweep");
            }
        }
        Ok(())
    }

    /// Notes that a layer was of use, so that the sweep leaves it.
    async fn mark(&self, point: &Point) {
        if clock::now().saturating_sub(used(point)) < MARK_AGAIN {
            return;
        }
        let mut labels = point.labels.clone();
        labels.insert(USED.to_owned(), clock::now().to_string());
        if let Err(error) = self.cluster.relabel(&point.id, &labels).await {
            tracing::warn!(point = point.id, %error, "a layer's use was not noted");
        }
    }

    /// Gives a build more tags, taking them from whatever build of the template has them. Answers the build's id.
    pub async fn tag(&self, target: &str, names: &[String]) -> Result<String, Fault> {
        check(names)?;
        let _tagging = self.tagging.lock().await;
        let found = self.kind(TEMPLATES).await?.into_iter().filter(|point| matches(point, target));
        let mut point = found
            .max_by_key(|point| point.made)
            .ok_or_else(|| Fault::Missing(format!("template '{target}' not found")))?;
        for name in names {
            tag(&mut point.labels, name);
        }
        self.cluster.relabel(&point.id, &point.labels).await?;
        self.take(told(&point, TEMPLATE), &point.id, names).await?;
        Ok(told(&point, BUILD).to_owned())
    }

    pub async fn untag(&self, name: &str, names: &[String]) -> Result<(), Fault> {
        check(names)?;
        let _tagging = self.tagging.lock().await;
        let builds = self.builds(name_and_tag(name).0).await?;
        if let Some(none) = names.iter().find(|name| !builds.iter().any(|point| has_tag(&point.labels, name))) {
            return Err(Fault::Missing(format!("template '{name}' has no tag '{none}'")));
        }
        let template = builds.first().map_or("", |point| told(point, TEMPLATE)).to_owned();
        self.take(&template, "", names).await
    }

    /// Removes layers no build has used in a week, and forgets builds that ended long ago.
    pub async fn sweep(&self) -> Result<usize, Fault> {
        let now = clock::now();
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner).retain(|_, job| job.made + JOBS_KEPT > now);
        let mut swept = self.files.sweep().await;
        let mut seen = HashSet::new();
        let mut layers = self.kind(LAYERS).await?;
        layers.sort_by_key(|point| std::cmp::Reverse(point.made));
        for point in layers {
            // Two builds at once may have made the same one.
            let twice = !seen.insert(told(&point, LAYER).to_owned());
            if (twice || used(&point) + LAYERS_KEPT < now) && self.cluster.forget(&point.id).await.is_ok() {
                swept += 1;
            }
        }
        Ok(swept)
    }
}

fn used(point: &Point) -> u64 {
    told(point, USED).parse().unwrap_or(point.made)
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

fn check(tags: &[String]) -> Result<(), Fault> {
    if tags.is_empty() {
        return Err(Fault::Invalid("no tag is named".to_owned()));
    }
    match tags.iter().find(|tag| !is_tag(tag)) {
        Some(tag) => {
            Err(Fault::Invalid(format!("'{tag}' is no tag: one has letters, digits, hyphens, dots and underscores")))
        }
        None => Ok(()),
    }
}
