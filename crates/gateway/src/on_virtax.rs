//! The cluster, as virtax.
//!
//! | here | on virtax |
//! | --- | --- |
//! | a template, a snapshot | a point |
//! | a sandbox | a machine from the point, on a copy of its disk and a network of its own |
//! | paused, with its memory | hibernated |
//! | paused, with its files alone | stopped |
//! | fork | capture, then as many machines from the point |

use std::time::Duration;

use async_trait::async_trait;
use futures_util::future::join_all;
use sandbar_core::record::{ENDS, ID, OWNER};
use sandbar_core::{Egress, Labels, egress};
use virtax::{
    Arrival, Bytes, Client, Error, Machine, Missing, Most, Net, Password, Ports, Protocol, RemoveDisks, Rule, Size,
    TunnelTo, UsesService,
};

use crate::clock;
use crate::cluster::{Build, Cluster, Fault, Io, Phase, Point, Spawn, To, Vm};
use crate::tunnel;

/// The guest service of the cluster's configuration that runs envd.
pub const SERVICE: &str = "sandbar";
/// Where a machine has the guest agent, whatever its image.
pub const AGENT: &str = "/virtax/services/sandbar/bin/sandbar-guest";
const HOLD: [&str; 2] = [AGENT, "hold"];
const NET: &str = "eth0";
const PIECE: &str = "piece";
const BUILDER: &str = "builder";
const SANDBOX: &str = "sandbox";
/// How long a disk, a network or a point may be there without its machine before it is taken for left behind.
const ORPHANED: Duration = Duration::from_secs(600);
/// The longest a machine is waited for that is between two phases.
const BETWEEN: Duration = Duration::from_secs(30);
const MIB: u64 = 1024 * 1024;

pub struct OnVirtax {
    client: Client,
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        let why = error.to_string();
        match error {
            // Nobody listens on the port: the machine is there.
            Error::Missing(Missing::NothingListens) => Self::Unavailable(why),
            Error::Invalid(_) => Self::Invalid(why),
            Error::Missing(_) => Self::Missing(why),
            Error::Conflict(_) => Self::Conflict(why),
            Error::Exhausted(_) => Self::NoRoom(why),
            Error::Unavailable(_) | Error::Transport(_) => Self::Unavailable(why),
            _ => Self::Internal(why),
        }
    }
}

fn arrived(arrival: Arrival) -> Result<Machine, Fault> {
    match arrival {
        Arrival::Arrived(machine) => Ok(machine),
        Arrival::CalledOff { why, .. } => Err(Fault::Unavailable(format!("the cluster called it off: {why}"))),
        Arrival::Overtaken(machine) => {
            Err(Fault::Conflict(format!("something else asked for the machine to be {}", machine.wanted)))
        }
    }
}

fn seen(machine: Machine) -> Vm {
    Vm {
        // What it is wanted to be: a gateway that starts in the middle of a hibernation must not take it for running.
        phase: match machine.wanted {
            virtax::Phase::Hibernated => Phase::Asleep,
            virtax::Phase::Stopped => Phase::Off,
            // Paused, too: a worker holds it, so it ends when its time comes.
            _ => Phase::Running,
        },
        cpus: machine.shape.cpus,
        memory_mb: machine.shape.memory.get() / MIB,
        address: machine.shape.nets().next().and_then(|net| net.address.clone()),
        egress: machine.shape.nets().next().map_or(Egress::Everything, |net| off_the_wire(&net.egress)),
        id: machine.id.to_string(),
        labels: machine.labels,
    }
}

fn on_the_wire(egress: &Egress) -> virtax::Egress {
    match egress {
        Egress::Everything => virtax::Egress::Everything,
        Egress::Nothing => virtax::Egress::Nothing,
        Egress::Rules(rules) => virtax::Egress::Rules(rules.iter().map(rule_on_the_wire).collect()),
    }
}

fn off_the_wire(egress: &virtax::Egress) -> Egress {
    match egress {
        virtax::Egress::Everything => Egress::Everything,
        virtax::Egress::Nothing => Egress::Nothing,
        virtax::Egress::Rules(rules) => Egress::Rules(rules.iter().filter_map(rule_off_the_wire).collect()),
    }
}

fn rule_on_the_wire(rule: &egress::Rule) -> Rule {
    let wire = if rule.allow { Rule::allow(&rule.to) } else { Rule::deny(&rule.to) };
    match rule.only {
        None => wire,
        Some((egress::Protocol::Tcp, port)) => wire.protocol(Protocol::Tcp).ports(Ports::One(port)),
        Some((egress::Protocol::Udp, port)) => wire.protocol(Protocol::Udp).ports(Ports::One(port)),
    }
}

/// One that says more than sandbar's own do is taken as all it denies, and as nothing of what it allows.
fn rule_off_the_wire(rule: &Rule) -> Option<egress::Rule> {
    let allow = rule.action == virtax::Action::Allow;
    let only = match (rule.protocol, rule.ports.as_slice()) {
        (None, []) => None,
        (Some(Protocol::Tcp), [Ports::One(port)]) => Some((egress::Protocol::Tcp, *port)),
        (Some(Protocol::Udp), [Ports::One(port)]) => Some((egress::Protocol::Udp, *port)),
        _ if allow => return None,
        _ => None,
    };
    Some(egress::Rule { allow, to: rule.to.clone(), only })
}

/// What a machine is made of, before there is the machine.
#[derive(Default)]
struct Pieces {
    disk: Option<String>,
    network: Option<String>,
}

impl OnVirtax {
    #[must_use]
    pub const fn new(client: Client) -> Self {
        Self { client }
    }

    async fn network(&self, of: &str) -> Result<String, Fault> {
        let made = self.client.networks().create().label(OWNER, PIECE).label(ID, of).await?;
        Ok(made.id.to_string())
    }

    /// A disk and a network at once: neither waits for the other.
    async fn pieces(
        &self,
        of: &str,
        disk: impl Future<Output = Result<virtax::Disk, Error>>,
    ) -> Result<(String, String), Fault> {
        let (disk, network) = tokio::join!(disk, self.network(of));
        match (disk, network) {
            (Ok(disk), Ok(network)) => Ok((disk.id.to_string(), network)),
            (disk, network) => {
                let fault = match (&disk, &network) {
                    (_, Err(fault)) => fault.clone(),
                    (Err(error), _) => Fault::Unavailable(error.to_string()),
                    _ => Fault::Internal("a piece was not made".to_owned()),
                };
                self.clear(Pieces { disk: disk.ok().map(|disk| disk.id.to_string()), network: network.ok() }).await;
                Err(fault)
            }
        }
    }

    /// The machine once it is in the phase it is wanted in. A gateway that was killed may have left it on its way, and
    /// until it has arrived the cluster refuses to send it anywhere else.
    async fn settled(&self, vm: &str) -> Result<Machine, Fault> {
        let machine = self.client.machine(vm);
        let now = machine.get().await?;
        if now.phase == now.wanted {
            return Ok(now);
        }
        match tokio::time::timeout(BETWEEN, machine.until(now.wanted)).await {
            Ok(arrived) => Ok(arrived?),
            Err(_) => Err(Fault::Unavailable(format!("the machine has not become {} in time", now.wanted))),
        }
    }

    async fn clear(&self, pieces: Pieces) {
        if let Some(disk) = pieces.disk
            && let Err(error) = self.client.disk(disk.as_str()).remove().await
        {
            tracing::warn!(disk, %error, "a disk is left for the sweep");
        }
        if let Some(network) = pieces.network
            && let Err(error) = self.client.network(network.as_str()).remove().await
        {
            tracing::warn!(network, %error, "a network is left for the sweep");
        }
    }

    /// Waits until a machine just asked for runs, and removes all of it when it does not.
    async fn started(
        &self,
        made: impl Future<Output = Result<Arrival, Error>>,
        pieces: Pieces,
        labels: &Labels,
    ) -> Result<Vm, Fault> {
        let fault = match made.await {
            Ok(Arrival::Arrived(machine)) => return Ok(seen(machine)),
            Ok(other) => {
                let id = other.machine().id.to_string();
                let fault = arrived(other).err().unwrap_or_else(|| Fault::Internal("it did not start".to_owned()));
                if let Err(error) = self.destroy(&id).await {
                    tracing::warn!(id, %error, "a machine that did not start is left");
                }
                return Err(fault);
            }
            Err(error) => Fault::from(error),
        };
        // The call may have broken after the cluster agreed on the machine: it is found by its id's label.
        let id = labels.get(ID).cloned().unwrap_or_default();
        match self.client.machines().list().label(ID, &id).await {
            Ok(found) if !found.is_empty() => {
                for machine in found {
                    let _ = self.destroy(machine.id.as_str()).await;
                }
            }
            _ => self.clear(pieces).await,
        }
        Err(fault)
    }

    async fn start(&self, spawn: Spawn) -> Result<Vm, Fault> {
        let of = spawn.labels.get(ID).cloned().unwrap_or_default();
        let point = self.client.points().get(spawn.point.as_str()).await?;
        let boot = point.disk("boot").ok_or_else(|| Fault::Internal("the point has no boot disk".to_owned()))?;
        let copy = self.client.disk(boot).copy().label(OWNER, PIECE).label(ID, &of).wait();
        let (disk, network) = self.pieces(&of, copy).await?;
        // Its egress is always said: a net that does not say has what the point's machine had.
        let net = Net::new(NET, network.as_str()).egress(on_the_wire(&spawn.egress));
        let pieces = Pieces { disk: Some(disk.clone()), network: Some(network) };
        if spawn.cold {
            let (cpus, memory) = match spawn.size {
                Some((cpus, memory_mb)) => (cpus, Bytes::mib(memory_mb)),
                None => (point.shape.cpus, point.shape.memory),
            };
            let mut machine = self
                .client
                .machines()
                .create_oci(disk.as_str(), Size::new(cpus, memory))
                .most(Most::new().cpus(cpus).memory(memory))
                .command(HOLD)
                .service(UsesService::new(SERVICE))
                .net(net);
            for (key, value) in &spawn.labels {
                machine = machine.label(key, value);
            }
            self.started(machine.wait(), pieces, &spawn.labels).await
        } else {
            let mut machine = self.client.machines().create_from_point(spawn.point.as_str(), disk.as_str()).net(net);
            for (key, value) in &spawn.labels {
                machine = machine.label(key, value);
            }
            self.started(machine.wait(), pieces, &spawn.labels).await
        }
    }
}

#[async_trait]
impl Cluster for OnVirtax {
    async fn vms(&self) -> Result<Vec<Vm>, Fault> {
        let machines = self.client.machines().list().label(OWNER, SANDBOX).await?;
        Ok(machines.into_iter().map(seen).collect())
    }

    async fn vm(&self, vm: &str) -> Result<Vm, Fault> {
        self.settled(vm).await.map(seen)
    }

    async fn points(&self) -> Result<Vec<Point>, Fault> {
        let points = self.client.points().list().await?;
        Ok(points
            .into_iter()
            .filter(|point| point.labels.contains_key(OWNER) && matches!(point.state, virtax::PointState::Ready))
            .map(|point| Point {
                id: point.id.to_string(),
                cpus: point.shape.cpus,
                memory_mb: point.shape.memory.get() / MIB,
                made: point.made.map_or(0, clock::millis),
                labels: point.labels,
            })
            .collect())
    }

    async fn spawn(&self, spawn: Spawn) -> Result<Vm, Fault> {
        let point = spawn.point.clone();
        let fault = match self.start(spawn).await {
            Ok(vm) => return Ok(vm),
            Err(fault) => fault,
        };
        // A point may go while a machine is made from it. The cluster then calls the start off, and says why in words
        // alone, so it is asked for the point.
        match self.client.points().get(point.as_str()).await {
            Err(Error::Missing(_)) => Err(Fault::Missing(format!("the snapshot has gone meanwhile: {fault}"))),
            _ => Err(fault),
        }
    }

    async fn boot(&self, build: Build, labels: &Labels) -> Result<Vm, Fault> {
        let of = labels.get(ID).cloned().unwrap_or_default();
        let mut image = self.client.disks().from_image(&build.image).label(OWNER, PIECE).label(ID, &of);
        if let Some(account) = build.sign_in {
            image = image.sign_in(account.username, Password::Text(account.password));
        }
        let (disk, network) = self.pieces(&of, image.wait()).await?;
        let pieces = Pieces { disk: Some(disk.clone()), network: Some(network.clone()) };
        if build.disk_mb > 0
            && let Err(error) = self.client.disk(disk.as_str()).grow(Bytes::mib(build.disk_mb)).await
            && !matches!(error, Error::Invalid(_))
        {
            // Invalid: the disk is as large already.
            self.clear(pieces).await;
            return Err(error.into());
        }
        let memory = Bytes::mib(build.memory_mb);
        let mut machine = self
            .client
            .machines()
            .create_oci(disk.as_str(), Size::new(build.cpus, memory))
            .most(Most::new().cpus(build.cpus).memory(memory))
            .command(HOLD)
            .service(UsesService::new(SERVICE))
            .net(Net::new(NET, network.as_str()));
        for (key, value) in labels {
            machine = machine.label(key, value);
        }
        self.started(machine.wait(), pieces, labels).await
    }

    async fn label(&self, vm: &str, labels: &Labels) -> Result<(), Fault> {
        self.client.machine(vm).update().labels(labels.clone()).await?;
        Ok(())
    }

    async fn egress(&self, vm: &str, egress: &Egress) -> Result<(), Fault> {
        self.client.machine(vm).egress(NET, on_the_wire(egress)).await?;
        Ok(())
    }

    async fn suspend(&self, vm: &str, memory: bool) -> Result<(), Fault> {
        let machine = self.client.machine(vm);
        let arrival = if memory {
            machine.hibernate().wait().await?
        } else {
            machine.stop().grace(Duration::from_secs(5)).wait().await?
        };
        arrived(arrival).map(drop)
    }

    async fn resume(&self, vm: &str) -> Result<Vm, Fault> {
        let machine = self.client.machine(vm);
        let arrival = match machine.get().await?.wanted {
            virtax::Phase::Stopped => machine.start().wait().await?,
            _ => machine.wake().wait().await?,
        };
        arrived(arrival).map(seen)
    }

    async fn capture(&self, vm: &str, labels: &Labels) -> Result<String, Fault> {
        let mut capture = self.client.machine(vm).capture();
        for (key, value) in labels {
            capture = capture.label(key, value);
        }
        let point = capture.await?;
        let ready = self.client.point(&point.id).ready().await;
        match ready {
            Ok(point) if matches!(point.state, virtax::PointState::Ready) => Ok(point.id.to_string()),
            other => {
                let _ = self.client.point(&point.id).remove().await;
                Err(match other {
                    Ok(point) => Fault::Unavailable(format!("the snapshot was not kept: {:?}", point.state)),
                    Err(error) => error.into(),
                })
            }
        }
    }

    async fn relabel(&self, point: &str, labels: &Labels) -> Result<(), Fault> {
        self.client.point(point).update().labels(labels.clone()).await?;
        Ok(())
    }

    async fn forget(&self, point: &str) -> Result<(), Fault> {
        self.client.point(point).remove().await?;
        Ok(())
    }

    async fn destroy(&self, vm: &str) -> Result<(), Fault> {
        let machine = self.client.machine(vm);
        let networks: Vec<_> = match machine.get().await {
            Ok(now) => now.shape.nets().map(|net| net.network.clone()).collect(),
            Err(Error::Missing(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        machine.stop().force().wait().await?;
        match machine.remove().disks(RemoveDisks::All).await {
            Ok(_) | Err(Error::Missing(_)) => {}
            Err(error) => return Err(error.into()),
        }
        for network in networks {
            // It costs nothing, and the sweep finds it again.
            if let Err(error) = self.client.network(&network).remove().await {
                tracing::warn!(%network, %error, "a network is left for the sweep");
            }
        }
        Ok(())
    }

    async fn dial(&self, vm: &str, to: &To, port: u16) -> Result<Box<dyn Io>, Fault> {
        let address = match to {
            To::Loopback => None,
            To::Address(address) => Some(address.clone()),
        };
        let (sending, sent) = tunnel::sending();
        let answer = self.client.machine(vm).tunnel(TunnelTo::Port { port, address }, sent).await?;
        Ok(Box::new(sending.answered(answer)))
    }

    async fn sweep(&self) -> Result<usize, Fault> {
        let before = clock::now().saturating_sub(u64::try_from(ORPHANED.as_millis()).unwrap_or(u64::MAX));
        let old = |made: Option<std::time::SystemTime>| made.is_some_and(|made| clock::millis(made) < before);
        let machines = self.client.machines().list().await?;
        let mut swept = 0;
        for machine in &machines {
            // A build may take long, and says itself when it is over in any case.
            let ends = machine.labels.get(ENDS).and_then(|ends| ends.parse::<u64>().ok());
            if machine.labels.get(OWNER).is_some_and(|owner| owner == BUILDER)
                && ends.is_none_or(|ends| ends < clock::now())
            {
                self.destroy(machine.id.as_str()).await?;
                swept += 1;
            }
        }
        let used: std::collections::HashSet<_> =
            machines.iter().flat_map(|machine| machine.shape.nets().map(|net| net.network.clone())).collect();
        for point in self.client.points().list().label(OWNER, PIECE).await? {
            if old(point.made) && self.client.point(&point.id).remove().await.is_ok() {
                swept += 1;
            }
        }
        let (disks, networks) =
            tokio::join!(async { self.client.disks().list().label(OWNER, PIECE).unused().await }, async {
                self.client.networks().list().label(OWNER, PIECE).await
            },);
        let disks: Vec<_> = disks?.into_iter().filter(|disk| old(disk.made)).collect();
        let networks: Vec<_> =
            networks?.into_iter().filter(|network| old(network.made) && !used.contains(&network.id)).collect();
        // A thing something took up meanwhile is refused, and stays.
        let gone = join_all(disks.iter().map(|disk| async { self.client.disk(&disk.id).remove().await.is_ok() })).await;
        swept += gone.into_iter().filter(|gone| *gone).count();
        let gone =
            join_all(networks.iter().map(|net| async { self.client.network(&net.id).remove().await.is_ok() })).await;
        swept += gone.into_iter().filter(|gone| *gone).count();
        Ok(swept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_come_back_as_they_were_sent() {
        let rule = |allow, to: &str, only| egress::Rule { allow, to: to.to_owned(), only };
        let rules = Egress::Rules(vec![
            rule(true, "1.1.1.1/32", None),
            rule(true, "8.8.8.8/32", Some((egress::Protocol::Udp, 53))),
            rule(true, "8.8.8.8/32", Some((egress::Protocol::Tcp, 53))),
            rule(false, "0.0.0.0/0", None),
        ]);
        for egress in [Egress::Everything, Egress::Nothing, rules] {
            assert_eq!(off_the_wire(&on_the_wire(&egress)), egress);
        }
        let more = virtax::Egress::Rules(vec![
            Rule::allow("1.1.1.1/32").ports(Ports::Span(1, 9)),
            Rule::deny("2.2.2.2/32").protocol(Protocol::Icmp),
        ]);
        assert_eq!(off_the_wire(&more), Egress::Rules(vec![rule(false, "2.2.2.2/32", None)]));
    }
}
