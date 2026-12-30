//! The life of a sandbox.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use sandbar_core::egress::Rule;
use sandbar_core::record::TOKEN_HASH;
use sandbar_core::{Egress, Labels, NetworkConfig, OnTimeout, Record};
use sandbar_gateway::clock;
use sandbar_gateway::cluster::{Cluster, Fault, Phase};
use sandbar_gateway::sandboxes::{New, Once, WARM};

use super::{gateway, new, ready, until};

#[tokio::test]
async fn a_sandbox_starts_with_its_own_token_and_variables_and_goes_without_a_trace() {
    let (cluster, sandboxes) = ready().await;
    let env = BTreeMap::from([("A".to_owned(), "1".to_owned())]);
    let made = sandboxes.create(New { env: env.clone(), ..new() }).await.unwrap();
    let id = made.record.id.clone();
    let envd = cluster.envd_of(id.as_str());
    assert_eq!(envd.token, Some(sandboxes.keyring().envd_token(&id)));
    assert_eq!(envd.env, env);
    assert_eq!(made.record.envd, "0.14.0");
    assert_eq!(made.record.disk_mb, 10_240);
    sandboxes.kill(&id).await.unwrap();
    assert!(cluster.machines().is_empty());
    assert!(matches!(sandboxes.get(&id), Err(Fault::Missing(_))));
    assert!(matches!(sandboxes.kill(&id).await, Err(Fault::Missing(_))));
}

#[tokio::test]
async fn a_fork_does_not_answer_to_the_token_it_woke_with() {
    let (cluster, sandboxes) = ready().await;
    let network = NetworkConfig { deny_out: Some(vec!["8.8.8.8".to_owned()]), ..NetworkConfig::default() };
    let source = sandboxes.create(New { network, ..new() }).await.unwrap();
    let points = cluster.point_count();
    let forks = sandboxes.fork(&source.record.id, 12, 60_000).await.unwrap();
    let mut tokens = HashSet::from([cluster.envd_of(source.record.id.as_str()).token]);
    for fork in &forks {
        let fork = fork.as_ref().unwrap();
        assert_eq!(fork.vm.egress, Egress::Rules(vec![Rule { allow: false, to: "8.8.8.8/32".to_owned(), only: None }]));
        assert!(tokens.insert(cluster.envd_of(fork.record.id.as_str()).token), "two have one token");
    }
    assert_eq!(tokens.len(), 13);
    assert_eq!(cluster.point_count(), points, "the fork's point is left");
}

#[tokio::test]
async fn a_fork_that_fails_does_not_fail_the_others() {
    let (cluster, sandboxes) = ready().await;
    let source = sandboxes.create(new()).await.unwrap();
    cluster.breaks("spawn");
    let forks = sandboxes.fork(&source.record.id, 3, 60_000).await.unwrap();
    assert_eq!(forks.iter().filter(|fork| fork.is_ok()).count(), 2);
    assert_eq!(cluster.machines().len(), 3);
}

#[tokio::test]
async fn a_sandbox_ends_when_its_time_comes() {
    let (cluster, sandboxes) = ready().await;
    let short = sandboxes.create(New { timeout: 100, ..new() }).await.unwrap();
    let long = sandboxes.create(new()).await.unwrap();
    until("the short one is gone", || cluster.machine_of(short.record.id.as_str()).is_none()).await;
    assert!(clock::now() >= short.record.ends, "it went too soon");
    assert!(sandboxes.get(&long.record.id).is_ok());
}

#[tokio::test]
async fn a_time_that_is_put_off_or_brought_forward_holds() {
    let (cluster, sandboxes) = ready().await;
    let later = sandboxes.create(New { timeout: 150, ..new() }).await.unwrap().record.id;
    let sooner = sandboxes.create(new()).await.unwrap().record.id;
    sandboxes.set_timeout(&later, 60_000, false).await.unwrap();
    sandboxes.set_timeout(&sooner, 100, false).await.unwrap();
    // A refresh never cuts short.
    sandboxes.set_timeout(&later, 1, true).await.unwrap();
    until("the one brought forward is gone", || cluster.machine_of(sooner.as_str()).is_none()).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(cluster.machine_of(later.as_str()).is_some());
}

#[tokio::test]
async fn an_end_that_fails_is_tried_again() {
    let (cluster, sandboxes) = ready().await;
    cluster.breaks("destroy");
    let made = sandboxes.create(New { timeout: 50, ..new() }).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(sandboxes.get(&made.record.id).is_ok(), "it is forgotten and still runs");
    tokio::time::sleep(Duration::from_millis(1_900)).await;
    until("it is gone", || cluster.machines().is_empty()).await;
}

#[tokio::test]
async fn paused_with_its_memory_it_goes_on_and_without_it_boots_again() {
    let (cluster, sandboxes) = ready().await;
    for (memory, phase, greeted) in [(true, Phase::Asleep, 4), (false, Phase::Off, 1)] {
        let id = sandboxes.create(new()).await.unwrap().record.id;
        sandboxes.pause(&id, memory).await.unwrap();
        assert_eq!(sandboxes.get(&id).unwrap().vm.phase, phase);
        assert!(matches!(sandboxes.pause(&id, memory).await, Err(Fault::Conflict(_))));
        let (sandbox, woke) = sandboxes.connect(&id, 60_000).await.unwrap();
        assert!(woke);
        assert_eq!(sandbox.vm.phase, Phase::Running);
        let envd = cluster.envd_of(id.as_str());
        assert_eq!(envd.token, Some(sandboxes.keyring().envd_token(&id)));
        // Twice when the template was built, once when it was made, and once when it woke.
        assert_eq!(envd.greeted, greeted);
    }
}

#[tokio::test]
async fn a_sandbox_made_to_pause_when_its_time_comes_is_paused() {
    let (cluster, sandboxes) = ready().await;
    for (on_timeout, phase) in [(OnTimeout::Pause, Phase::Asleep), (OnTimeout::PauseFilesystem, Phase::Off)] {
        let id = sandboxes.create(New { timeout: 50, on_timeout, ..new() }).await.unwrap().record.id;
        until("it is paused", || cluster.machine_of(id.as_str()).unwrap().phase == phase).await;
    }
}

#[tokio::test]
async fn connecting_never_cuts_a_running_sandbox_short() {
    let (_, sandboxes) = ready().await;
    let made = sandboxes.create(new()).await.unwrap().record;
    let (sandbox, woke) = sandboxes.connect(&made.id, 10).await.unwrap();
    assert!(!woke);
    assert_eq!(sandbox.record.ends, made.ends);
    let (sandbox, _) = sandboxes.connect(&made.id, 120_000).await.unwrap();
    assert!(sandbox.record.ends > made.ends);
}

#[tokio::test]
async fn many_who_connect_to_a_sleeping_sandbox_wake_it_once() {
    let (_, sandboxes) = ready().await;
    let id = sandboxes.create(new()).await.unwrap().record.id;
    sandboxes.pause(&id, true).await.unwrap();
    let connects = (0..20).map(|_| {
        let (sandboxes, id) = (sandboxes.clone(), id.clone());
        tokio::spawn(async move { sandboxes.connect(&id, 60_000).await.unwrap().1 })
    });
    let mut woke = 0;
    for connect in connects.collect::<Vec<_>>() {
        woke += u32::from(connect.await.unwrap());
    }
    assert_eq!(woke, 1);
}

#[tokio::test]
async fn a_gateway_that_starts_again_takes_all_over() {
    let (cluster, before) = ready().await;
    let metadata = BTreeMap::from([("user".to_owned(), "漢字".repeat(200))]);
    let kept = before.create(New { metadata, ..new() }).await.unwrap().record;
    let due = before.create(New { timeout: 400, ..new() }).await.unwrap().record.id;
    let asleep = before.create(new()).await.unwrap().record.id;
    before.pause(&asleep, true).await.unwrap();
    let after = gateway(&cluster);
    assert_eq!(after.recover().await.unwrap(), 3);
    assert_eq!(after.get(&kept.id).unwrap().record, kept);
    assert_eq!(after.get(&asleep).unwrap().vm.phase, Phase::Asleep);
    assert_eq!(after.keyring().envd_token(&kept.id), before.keyring().envd_token(&kept.id));
    until("the one that is due is gone", || cluster.machine_of(due.as_str()).is_none()).await;
}

/// What the cluster is told of a sandbox made this many milliseconds before another.
fn before_it(labels: &Labels, by: u64) -> Labels {
    let record = Record::read(labels).unwrap();
    Record { started: record.started - by, ..record }.labels(&labels[TOKEN_HASH]).unwrap()
}

#[tokio::test]
async fn a_machine_that_comes_late_is_taken_over() {
    let (cluster, before) = ready().await;
    let short = before.create(New { timeout: 700, ..new() }).await.unwrap().vm;
    let long = before.create(new()).await.unwrap().vm;
    for vm in [&short, &long] {
        cluster.lose(&vm.id);
    }
    let after = gateway(&cluster);
    assert_eq!(after.recover().await.unwrap(), 0);
    cluster.arrives(short.labels.clone());
    cluster.arrives(long.labels);
    after.reconcile().await.unwrap();
    assert_eq!(after.all().len(), 2);
    // It has its token, and ends in its time.
    let record = Record::read(&short.labels).unwrap();
    assert_eq!(cluster.envd_of(record.id.as_str()).token, Some(after.keyring().envd_token(&record.id)));
    until("the short one is gone", || cluster.machines().len() == 1).await;
}

#[tokio::test]
async fn a_machine_that_comes_late_for_a_sandbox_that_has_one_is_removed() {
    let (cluster, sandboxes) = ready().await;
    let made = sandboxes.create(new()).await.unwrap();
    let late = before_it(&made.vm.labels, 300);
    cluster.arrives(late.clone());
    sandboxes.reconcile().await.unwrap();
    assert_eq!(cluster.machines().len(), 1);
    assert_eq!(cluster.machine_of(made.record.id.as_str()).unwrap().id, made.vm.id);
    // Nor does one bring a sandbox back that was killed.
    sandboxes.kill(&made.record.id).await.unwrap();
    cluster.arrives(late.clone());
    sandboxes.reconcile().await.unwrap();
    assert!(cluster.machines().is_empty());
    assert!(sandboxes.all().is_empty());
    // A gateway that finds both keeps the one its caller was told of, in whatever order they come.
    let made = sandboxes.create(new()).await.unwrap();
    for by in 1..5 {
        cluster.arrives(before_it(&made.vm.labels, by));
    }
    let after = gateway(&cluster);
    after.recover().await.unwrap();
    assert_eq!(cluster.machines().len(), 1);
    assert_eq!(after.get(&made.record.id).unwrap().vm.id, made.vm.id);
}

#[tokio::test]
async fn a_change_that_comes_late_is_seen_before_the_next_one() {
    let (cluster, sandboxes) = ready().await;
    let id = sandboxes.create(new()).await.unwrap().record.id;
    let vm = cluster.machine_of(id.as_str()).unwrap().id;
    // The gateway before this one had asked for it to sleep.
    cluster.suspend(&vm, true).await.unwrap();
    let (sandbox, woke) = sandboxes.connect(&id, 60_000).await.unwrap();
    assert!(woke, "it is said to run and sleeps");
    assert_eq!(sandbox.vm.phase, Phase::Running);
    cluster.suspend(&vm, true).await.unwrap();
    assert!(matches!(sandboxes.pause(&id, true).await, Err(Fault::Conflict(_))));
    assert_eq!(sandboxes.get(&id).unwrap().vm.phase, Phase::Asleep);
    // Or to have more time.
    sandboxes.connect(&id, 60_000).await.unwrap();
    let mut record = sandboxes.get(&id).unwrap().record;
    record.ends += 60_000;
    let labels = &cluster.machine_of(id.as_str()).unwrap().labels;
    cluster.label(&vm, &record.labels(&labels[TOKEN_HASH]).unwrap()).await.unwrap();
    assert_eq!(sandboxes.reconcile().await.unwrap(), 1);
    assert_eq!(sandboxes.get(&id).unwrap().record, record);
    assert_eq!(sandboxes.reconcile().await.unwrap(), 0);
    // Or to go, and was killed before its machine was.
    let other = sandboxes.create(new()).await.unwrap();
    let over = Record { ends: 0, ..other.record.clone() }.labels(&other.vm.labels[TOKEN_HASH]).unwrap();
    cluster.label(&other.vm.id, &over).await.unwrap();
    assert_eq!(sandboxes.reconcile().await.unwrap(), 1);
    assert!(matches!(sandboxes.get(&other.record.id), Err(Fault::Missing(_))));
    assert_eq!(cluster.machines().len(), 1);
    cluster.lose(&vm);
    assert!(matches!(sandboxes.connect(&id, 60_000).await, Err(Fault::Missing(_))));
    assert!(sandboxes.all().is_empty());
}

#[tokio::test]
async fn a_gateway_that_starts_waits_until_nothing_changes() {
    let (cluster, before) = ready().await;
    let made = before.create(new()).await.unwrap();
    let vm = cluster.machine_of(made.record.id.as_str()).unwrap();
    cluster.lose(&vm.id);
    let after = gateway(&cluster);
    let late = {
        let cluster = cluster.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let vm = cluster.arrives(vm.labels);
            tokio::time::sleep(Duration::from_millis(250)).await;
            cluster.suspend(&vm, true).await.unwrap();
        }
    };
    let (found, ()) = tokio::join!(after.recover(), late);
    assert_eq!(found.unwrap(), 1);
    assert_eq!(after.get(&made.record.id).unwrap().vm.phase, Phase::Asleep);
}

#[tokio::test]
async fn a_boot_that_was_cut_off_is_seen_through() {
    let (cluster, before) = ready().await;
    let variables = |kept: &str| BTreeMap::from([("KEPT".to_owned(), kept.to_owned())]);
    let network = NetworkConfig {
        allow_out: Some(vec!["example.com".to_owned()]),
        deny_out: Some(vec!["0.0.0.0/0".to_owned()]),
        ..NetworkConfig::default()
    };
    let id = before.create(New { env: variables("1"), network, ..new() }).await.unwrap().record.id;
    before.pause(&id, false).await.unwrap();
    // The machine starts, and nobody is left to tell it who it is.
    cluster.resume(&cluster.machine_of(id.as_str()).unwrap().id).await.unwrap();
    assert!(cluster.envd_of(id.as_str()).env.is_empty());
    let after = gateway(&cluster);
    after.recover().await.unwrap();
    let envd = cluster.envd_of(id.as_str());
    assert_eq!(envd.token, Some(after.keyring().envd_token(&id)));
    assert_eq!(envd.env, variables("1"));
    assert_eq!(envd.turns.len(), 1);
    // One that has its variables keeps them, whatever was once put by.
    let (snapshot, _) = after.snapshot(&id, None, false).await.unwrap();
    let copy = after.create(New { template: snapshot, env: variables("2"), ..new() }).await.unwrap().record.id;
    gateway(&cluster).recover().await.unwrap();
    assert_eq!(cluster.envd_of(copy.as_str()).env, variables("2"));
}

#[tokio::test]
async fn a_kill_that_was_cut_off_is_seen_through() {
    let (cluster, before) = ready().await;
    let id = before.create(new()).await.unwrap().record.id;
    let vm = cluster.machine_of(id.as_str()).unwrap().id;
    cluster.breaks("destroy");
    assert!(before.kill(&id).await.is_err());
    // It has stopped and is not removed, which is how one looks that is paused without its memory.
    cluster.suspend(&vm, false).await.unwrap();
    let after = gateway(&cluster);
    assert_eq!(after.recover().await.unwrap(), 0);
    assert!(cluster.machines().is_empty());
}

#[tokio::test]
async fn looking_for_late_machines_harms_none_that_is_being_made() {
    let (cluster, sandboxes) = ready().await;
    let looking = tokio::spawn({
        let sandboxes = sandboxes.clone();
        async move {
            loop {
                sandboxes.reconcile().await.unwrap();
                tokio::task::yield_now().await;
            }
        }
    });
    let lives = (0..60).map(|number| {
        let sandboxes = sandboxes.clone();
        tokio::spawn(async move {
            let once = Once { key: format!("order-{number}"), request: "x".to_owned() };
            let asked = New { once: (number % 2 == 0).then_some(once), ..new() };
            let made = sandboxes.create(asked).await.unwrap().record.id;
            let forks = sandboxes.fork(&made, 2, 60_000).await.unwrap();
            if number % 3 == 0 {
                sandboxes.kill(&made).await.unwrap();
            }
            forks
                .into_iter()
                .map(|fork| fork.unwrap().record.id)
                .chain((number % 3 != 0).then_some(made))
                .collect::<Vec<_>>()
        })
    });
    let mut left = Vec::new();
    for life in lives.collect::<Vec<_>>() {
        left.extend(life.await.unwrap());
    }
    looking.abort();
    assert_eq!(left.len(), 160);
    assert_eq!(cluster.machines().len(), 160);
    assert_eq!(sandboxes.all().len(), 160);
    for id in left {
        assert_eq!(sandboxes.get(&id).unwrap().vm.id, cluster.machine_of(id.as_str()).unwrap().id);
    }
}

#[tokio::test(start_paused = true)]
async fn sandboxes_that_hang_do_not_hold_a_gateway_up_one_after_the_other() {
    let (cluster, before) = ready().await;
    let mut ids = Vec::new();
    for _ in 0..20 {
        let made = before.create(new()).await.unwrap();
        cluster.hang(&made.vm.id);
        ids.push(made.record.id);
    }
    let answers = before.create(new()).await.unwrap().record.id;
    let after = gateway(&cluster);
    let began = tokio::time::Instant::now();
    assert_eq!(after.recover().await.unwrap(), 21);
    assert!(began.elapsed() < WARM * 2, "it took {:?}", began.elapsed());
    // They are there all the same, and can be ended.
    ids.push(answers);
    for id in &ids {
        after.kill(id).await.unwrap();
    }
    assert!(cluster.machines().is_empty());
}

#[tokio::test]
async fn a_sandbox_is_told_when_what_it_may_reach_by_name_changes() {
    let (cluster, sandboxes) = ready().await;
    let network = |allow: &[&str]| NetworkConfig {
        allow_out: Some(allow.iter().map(|text| (*text).to_owned()).collect()),
        deny_out: Some(vec!["0.0.0.0/0".to_owned()]),
        ..NetworkConfig::default()
    };
    let named = New { network: network(&["example.com"]), on_timeout: OnTimeout::PauseFilesystem, ..new() };
    let id = sandboxes.create(named).await.unwrap().record.id;
    let turns = || cluster.envd_of(id.as_str()).turns;
    // It starts from a point, and then the program in it asks the host service itself.
    assert!(turns().is_empty());
    sandboxes.set_network(&id, network(&["example.com", "1.1.1.1"]), None).await.unwrap();
    sandboxes.set_network(&id, network(&["1.1.1.1"]), None).await.unwrap();
    // No names before and none after: it has nothing to be told.
    sandboxes.set_network(&id, network(&["1.1.1.2"]), None).await.unwrap();
    let ports = "port 80 3080\nport 443 3443\n";
    let first = format!("name example.com\ndirect 1.1.1.1/32\nturned 0.0.0.0/0\n{ports}");
    assert_eq!(turns(), [first, String::new()]);
    // One that boots again has forgotten.
    sandboxes.set_network(&id, network(&["example.com"]), None).await.unwrap();
    sandboxes.pause(&id, false).await.unwrap();
    sandboxes.connect(&id, 60_000).await.unwrap();
    assert_eq!(turns().last().unwrap(), &format!("name example.com\nturned 0.0.0.0/0\n{ports}"));
}

#[tokio::test]
async fn what_the_cluster_holds_is_what_the_gateway_says() {
    let (cluster, sandboxes) = ready().await;
    let id = sandboxes.create(new()).await.unwrap().record.id;
    sandboxes.set_timeout(&id, 90_000, false).await.unwrap();
    let network = NetworkConfig { deny_out: Some(vec!["0.0.0.0/0".to_owned()]), ..NetworkConfig::default() };
    sandboxes.set_network(&id, network, None).await.unwrap();
    let vm = cluster.machine_of(id.as_str()).unwrap();
    assert_eq!(vm.egress, Egress::Nothing);
    assert_eq!(Record::read(&vm.labels).unwrap(), sandboxes.get(&id).unwrap().record);
    // A change the cluster did not take is not told as if it had.
    let before = sandboxes.get(&id).unwrap().record;
    cluster.breaks("label");
    assert!(sandboxes.set_timeout(&id, 1, false).await.is_err());
    assert_eq!(sandboxes.get(&id).unwrap().record, before);
}

#[tokio::test]
async fn a_create_that_fails_leaves_nothing() {
    let (cluster, sandboxes) = ready().await;
    cluster.breaks("spawn");
    assert!(matches!(sandboxes.create(new()).await, Err(Fault::Unavailable(_))));
    let missing = New { template: "none".to_owned(), ..new() };
    assert!(matches!(sandboxes.create(missing).await, Err(Fault::Missing(_))));
    let large = New { metadata: BTreeMap::from([("k".to_owned(), "v".repeat(20_000))]), ..new() };
    assert!(matches!(sandboxes.create(large).await, Err(Fault::Invalid(_))));
    let resized = New { cpus: Some(64), ..new() };
    assert!(matches!(sandboxes.create(resized).await, Err(Fault::Invalid(_))));
    assert!(cluster.machines().is_empty());
}

#[tokio::test]
async fn a_caller_that_hangs_up_leaves_no_sandbox_that_nobody_knows() {
    let (cluster, sandboxes) = ready().await;
    let creating = sandboxes.create(New { timeout: 200, ..new() });
    assert!(tokio::time::timeout(Duration::from_millis(1), creating).await.is_err());
    until("it is made and known", || sandboxes.all().len() == 1).await;
    until("it ends in its time", || cluster.machines().is_empty()).await;
}

#[tokio::test]
async fn a_request_sent_again_finds_what_it_made() {
    let (cluster, sandboxes) = ready().await;
    let asked = |request: &str| New {
        once: Some(Once { key: "order-7".to_owned(), request: request.to_owned() }),
        env: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
        ..new()
    };
    let (one, other) = tokio::join!(sandboxes.create(asked("x")), sandboxes.create(asked("x")));
    let (made, refused) = if one.is_ok() { (one, other) } else { (other, one) };
    let id = made.unwrap().record.id;
    assert!(matches!(refused, Err(Fault::InProgress(_))));
    assert_eq!(sandboxes.create(asked("x")).await.unwrap().record.id, id);
    assert!(matches!(sandboxes.create(asked("y")).await, Err(Fault::Mismatch(_))));
    // The key is not kept anywhere, and a new gateway knows it all the same.
    let after = gateway(&cluster);
    after.recover().await.unwrap();
    assert_eq!(after.create(asked("x")).await.unwrap().record.id, id);
    assert_eq!(cluster.machines().len(), 1);
}

#[tokio::test]
async fn a_snapshot_starts_sandboxes_and_one_of_the_same_name_takes_its_place() {
    let (cluster, sandboxes) = ready().await;
    let source = sandboxes.create(new()).await.unwrap().record.id;
    let (first, _) = sandboxes.snapshot(&source, Some("mine:v1".to_owned()), true).await.unwrap();
    let (second, name) = sandboxes.snapshot(&source, Some("mine".to_owned()), false).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(name.as_deref(), Some("mine"));
    assert_eq!(sandboxes.snapshots().await.unwrap().len(), 1);
    sandboxes.kill(&source).await.unwrap();
    for template in [second.clone(), format!("{second}:default"), "mine".to_owned()] {
        let made = sandboxes.create(New { template, ..new() }).await.unwrap().record;
        assert_eq!(made.template, second);
        // It has its disk alone, so envd was greeted for the first time.
        assert_eq!(cluster.envd_of(made.id.as_str()).greeted, 1);
    }
    let taken = sandboxes.create(new()).await.unwrap().record.id;
    assert!(matches!(sandboxes.snapshot(&taken, Some("base".to_owned()), true).await, Err(Fault::Conflict(_))));
    sandboxes.forget(&second).await.unwrap();
    assert!(sandboxes.snapshots().await.unwrap().is_empty());
    assert!(matches!(sandboxes.forget(&second).await, Err(Fault::Missing(_))));
}

#[tokio::test]
async fn variables_outlive_the_memory_they_were_in() {
    let (cluster, sandboxes) = ready().await;
    let env = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
    };
    let id = sandboxes.create(New { env: env(&[("A", "1"), ("B", "2")]), ..new() }).await.unwrap().record.id;
    let (snapshot, _) = sandboxes.snapshot(&id, None, false).await.unwrap();
    sandboxes.pause(&id, false).await.unwrap();
    sandboxes.connect(&id, 60_000).await.unwrap();
    assert_eq!(cluster.envd_of(id.as_str()).env, env(&[("A", "1"), ("B", "2")]));
    let made = New { template: snapshot, env: env(&[("B", "3")]), ..new() };
    let made = sandboxes.create(made).await.unwrap().record.id;
    assert_eq!(cluster.envd_of(made.as_str()).env, env(&[("A", "1"), ("B", "3")]));
}

#[tokio::test]
async fn a_machine_somebody_removed_is_let_go() {
    let (cluster, sandboxes) = ready().await;
    let (lost, kept) = (sandboxes.create(new()).await.unwrap(), sandboxes.create(new()).await.unwrap());
    cluster.lose(&lost.vm.id);
    sandboxes.reconcile().await.unwrap();
    assert!(sandboxes.get(&lost.record.id).is_err());
    assert!(sandboxes.get(&kept.record.id).is_ok());
    cluster.breaks("vms");
    assert!(sandboxes.reconcile().await.is_err());
    assert!(sandboxes.get(&kept.record.id).is_ok(), "a cluster that does not answer has not lost its machines");
}
