//! Templates: what their steps do, what is kept of them, and which build a name means.

use std::collections::BTreeMap;
use std::sync::Arc;

use sandbar_core::OnTimeout;
use sandbar_core::template::tags;
use sandbar_gateway::cluster::Fault;
use sandbar_gateway::sandboxes::{New, told};
use sandbar_gateway::steps::Step;
use sandbar_gateway::templates::{BUILD, From, Job, Recipe, SNAPSHOTS, State};

use super::fake::Fake;
use super::{SIZE, attempt, build, builder, gateway, new, ready, recipe};

fn step(kind: &str, args: &[&str]) -> Step {
    Step { kind: kind.to_owned(), args: args.iter().map(|arg| (*arg).to_owned()).collect(), files: None, force: false }
}

fn run(text: &str) -> Step {
    step("RUN", &[text])
}

fn of(steps: &[Step]) -> Recipe {
    Recipe { steps: steps.to_vec(), ..recipe() }
}

fn from(template: &str) -> Recipe {
    Recipe { from: From::Template(template.to_owned()), ..recipe() }
}

/// How many of a build's steps were taken from a layer.
fn cached(job: &Arc<Job>) -> usize {
    job.log.entries(|entries| entries.iter().filter(|entry| entry.message.starts_with("CACHED")).count())
}

#[tokio::test]
async fn a_step_has_what_the_steps_before_it_left() {
    let cluster = Arc::new(Fake::default());
    let (templates, sandboxes) = (builder(&cluster), gateway(&cluster));
    let steps = [
        run("one"),
        step("ENV", &["A", "1", "B", "$A 2 $NONE"]),
        step("WORKDIR", &["app"]),
        step("USER", &["$A-dev", "true"]),
        step("RUN", &["two", "root"]),
        step("WORKDIR", &["/srv"]),
        run("three"),
    ];
    build(&templates, "mine", of(&steps)).await;
    let made = sandboxes.create(New { template: "mine".to_owned(), ..new() }).await.unwrap().record;
    let envd = cluster.envd_of(made.id.as_str());
    assert_eq!(envd.ran, ["user ~ one", "root /home/user/app two", "1-dev /srv three"]);
    // And its sandboxes have what the last step left.
    assert_eq!((envd.user.as_str(), envd.workdir.as_deref()), ("1-dev", Some("/srv")));
    assert_eq!((made.user.as_str(), made.workdir.as_deref()), ("1-dev", Some("/srv")));
    let mut env = BTreeMap::from([("A".to_owned(), "1".to_owned()), ("B".to_owned(), "1 2 $NONE".to_owned())]);
    assert_eq!(envd.env, env);
    env.insert("A".to_owned(), "mine".to_owned());
    let own = BTreeMap::from([("A".to_owned(), "mine".to_owned())]);
    let made = sandboxes.create(New { template: "mine".to_owned(), env: own, ..new() }).await.unwrap().record.id;
    assert_eq!(cluster.envd_of(made.as_str()).env, env);
}

#[tokio::test]
async fn a_build_goes_on_from_the_last_layer_it_shares() {
    let cluster = Arc::new(Fake::default());
    let templates = builder(&cluster);
    let steps = [run("one"), step("ENV", &["A", "1"]), run("slow"), run("two")];
    assert_eq!(cached(&build(&templates, "mine", of(&steps)).await), 0);
    // The image, and the step that took long. The others cost less to run than to keep.
    assert_eq!(cluster.points_of("layer").len(), 2);
    assert_eq!(cluster.booted(), 1);

    let again = build(&templates, "mine", of(&steps)).await;
    assert_eq!((cached(&again), cluster.booted()), (3, 1));
    let point = cluster.points_of("template").remove(0);
    assert_eq!(told(&point, BUILD), again.id);
    // What the layer's machine was told is there, though nothing ran again.
    let sandboxes = gateway(&cluster);
    let id = sandboxes.create(New { template: "mine".to_owned(), ..new() }).await.unwrap().record.id;
    let envd = cluster.envd_of(id.as_str());
    assert_eq!(envd.ran, ["user ~ one", "user ~ slow", "user ~ two"]);
    assert_eq!(envd.env["A"], "1");

    let other = [run("one"), step("ENV", &["A", "2"]), run("slow"), run("two")];
    assert_eq!((cached(&build(&templates, "mine", of(&other)).await), cluster.booted()), (0, 1), "from the image on");
    let mut forced = steps.clone();
    forced[3].force = true;
    assert_eq!(cached(&build(&templates, "mine", of(&forced)).await), 3);
    forced[2].force = true;
    assert_eq!(cached(&build(&templates, "mine", of(&forced)).await), 0);
    let afresh = Recipe { force: true, ..of(&steps) };
    assert_eq!((cached(&build(&templates, "mine", afresh).await), cluster.booted()), (0, 2));

    // The image, and the slow step after each of the two before it. One that is made again takes the other's place.
    assert_eq!(cluster.points_of("layer").len(), 3);
    assert_eq!(templates.sweep().await.unwrap(), 0);
    assert_eq!(cached(&build(&templates, "mine", of(&steps)).await), 3);
}

#[tokio::test]
async fn a_build_whose_layer_is_replaced_meanwhile_takes_the_new_one() {
    let cluster = Arc::new(Fake::default());
    let templates = builder(&cluster);
    build(&templates, "mine", of(&[run("slow")])).await;
    cluster.breaks("the point");
    assert_eq!(cached(&build(&templates, "mine", of(&[run("slow")])).await), 1);
    assert_eq!(cluster.booted(), 1);
}

#[tokio::test]
async fn a_build_that_fails_says_where_and_leaves_what_was_there() {
    let (cluster, sandboxes) = ready().await;
    let templates = builder(&cluster);
    let failed = async |recipe| match attempt(&templates, "base", recipe).await.state() {
        State::Failed(step, why) => (step, why),
        state => panic!("{state:?}"),
    };
    let (step_, why) = failed(of(&[run("one"), run("exit 3")])).await;
    assert_eq!((step_.as_str(), why.as_str()), ("2", "failed to run command: command failed: exit status 3"));
    assert_eq!(failed(of(&[step("HEALTHCHECK", &[])])).await.0, "1");
    assert_eq!(failed(of(&[step("COPY", &["a", "b"])])).await.0, "1");
    assert_eq!(failed(of(&[step("USER", &["a b"])])).await.0, "1");
    assert_eq!(failed(Recipe { start: Some("exit 1".to_owned()), ..recipe() }).await.0, "finalize");
    assert_eq!(failed(from("none")).await.0, "base");
    cluster.breaks("boot");
    assert_eq!(failed(Recipe { force: true, ..recipe() }).await.0, "base");
    assert!(cluster.machines().is_empty(), "no builder is left");
    assert!(sandboxes.create(new()).await.is_ok(), "the template there was still is");
}

#[tokio::test]
async fn a_template_is_kept_once_its_server_is_up() {
    let cluster = Arc::new(Fake::default());
    let (templates, sandboxes) = (builder(&cluster), gateway(&cluster));
    let serving = Recipe { start: Some("serve".to_owned()), ready: Some("ready".to_owned()), ..recipe() };
    build(&templates, "server", serving).await;
    let id = sandboxes.create(New { template: "server".to_owned(), ..new() }).await.unwrap().record.id;
    assert!(cluster.envd_of(id.as_str()).serves);
    // One built on it boots, at a size of its own, and starts the same server unless it has another.
    let job = templates.ask("child", &[], sandbar_gateway::templates::Size { cpus: 4, ..SIZE }).await.unwrap();
    templates.start(Arc::clone(&job), from("server")).unwrap().await.unwrap();
    assert_eq!(job.state(), State::Ready);
    let made = sandboxes.create(New { template: "child".to_owned(), ..new() }).await.unwrap();
    assert_eq!(made.vm.cpus, 4);
    let envd = cluster.envd_of(made.record.id.as_str());
    assert!(envd.serves);
    assert_eq!(envd.ran.iter().filter(|ran| ran.ends_with(" serve")).count(), 1);
    let quiet = Recipe { ready: Some("one".to_owned()), ..from("server") };
    build(&templates, "quiet", quiet).await;
    let id = sandboxes.create(New { template: "quiet".to_owned(), ..new() }).await.unwrap().record.id;
    assert!(!cluster.envd_of(id.as_str()).serves);
}

#[tokio::test]
async fn a_sandbox_is_made_though_its_template_is_built_again_meanwhile() {
    let (cluster, sandboxes) = ready().await;
    cluster.breaks("the point");
    assert!(sandboxes.create(new()).await.is_ok());
    let missing = New { template: "none".to_owned(), ..new() };
    assert!(matches!(sandboxes.create(missing).await, Err(Fault::Missing(_))));
}

#[tokio::test]
async fn a_tag_is_on_one_build_and_a_build_without_a_tag_goes() {
    let cluster = Arc::new(Fake::default());
    let templates = builder(&cluster);
    let first = build(&templates, "mine:v1", recipe()).await;
    let second = build(&templates, "mine", recipe()).await;
    assert_eq!((first.template.clone(), 2), (second.template.clone(), cluster.points_of("template").len()));
    let on = || {
        let mut on: Vec<_> = cluster
            .points_of("template")
            .iter()
            .map(|point| (told(point, BUILD).to_owned(), tags(&point.labels).map(str::to_owned).collect::<Vec<_>>()))
            .collect();
        on.sort_by_key(|(build, _)| *build != first.id);
        on
    };
    let names = |names: &[&str]| -> Vec<String> { names.iter().map(|name| (*name).to_owned()).collect() };
    assert_eq!(templates.tag("mine:v1", &names(&["stable"])).await.unwrap(), first.id);
    assert_eq!(on(), [(first.id.clone(), names(&["stable", "v1"])), (second.id.clone(), names(&["default"]))]);
    assert_eq!(templates.tag("mine", &names(&["stable"])).await.unwrap(), second.id);
    assert_eq!(on(), [(first.id.clone(), names(&["v1"])), (second.id.clone(), names(&["default", "stable"]))]);
    assert!(matches!(templates.untag("mine", &names(&["none"])).await, Err(Fault::Missing(_))));
    templates.untag("mine", &names(&["v1"])).await.unwrap();
    assert_eq!(on(), [(second.id.clone(), names(&["default", "stable"]))]);
    let third = build(&templates, "mine", recipe()).await;
    assert_eq!(on().len(), 2);
    assert_eq!(templates.tag("mine", &names(&["stable"])).await.unwrap(), third.id);
    assert_eq!(on(), [(third.id.clone(), names(&["default", "stable"]))]);
}

#[tokio::test]
async fn names_and_sizes_that_cannot_be_are_refused() {
    let (cluster, sandboxes) = ready().await;
    let templates = builder(&cluster);
    for name in ["", "A", "a b", "a:", ":v1", "a:b:c", "a/b"] {
        assert!(matches!(templates.ask(name, &[], SIZE).await, Err(Fault::Invalid(_))), "{name}");
    }
    let none = sandbar_gateway::templates::Size { cpus: 0, ..SIZE };
    assert!(matches!(templates.ask("a", &[], none).await, Err(Fault::Invalid(_))));
    let id = sandboxes.create(New { on_timeout: OnTimeout::Pause, ..new() }).await.unwrap().record.id;
    sandboxes.snapshot(&id, Some("shot".to_owned()), true).await.unwrap();
    assert_eq!(cluster.points_of(SNAPSHOTS).len(), 1);
    assert!(matches!(templates.ask("shot", &[], SIZE).await, Err(Fault::Conflict(_))));
}
