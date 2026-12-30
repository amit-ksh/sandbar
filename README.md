# sandbar

[![ci](https://github.com/amit-ksh/sandbar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/amit-ksh/sandbar/actions/workflows/ci.yml)

E2B's sandbox API on your own [virtax](https://virtax.dev) cluster. Code written for E2B's cloud runs unchanged: set
`E2B_DOMAIN` and `E2B_API_KEY`, and `Sandbox.create()` starts a microVM on your servers.

[![The video: E2B's API, self-hosted](docs/video.jpg)](https://youtu.be/exjNqWqraa8)

**[The video](https://youtu.be/exjNqWqraa8)** (2:50) says what it is for, shows it run, and explains two things that were
hard: forks that hold a copy of their source's token, and a gateway that is killed in the middle of its work. What is
typed in it was typed by a script, in one take on a GitHub runner, and is not sped up. `serve`, `ask`, `make` and `curl`
are small helpers of that script; the rest is E2B's SDK.

```python
from e2b import Sandbox                       # E2B's own SDK, as it is on PyPI

sandbox = Sandbox.create("base")              # a microVM, from a snapshot in which everything runs already
sandbox.commands.run("python3 server.py", background=True)
forks = sandbox.fork(count=3)                 # three more, each with the server running and its memory as it was
sandbox.pause()                               # its memory goes to disk, and the server has room for others
sandbox.connect()                             # and it goes on where it was
```

[`examples/tour.py`](examples/tour.py) does that and more, and CI runs it on every push. This is what it printed there:

```
A server is forked while it runs
  create a sandbox                                 233 ms
  the source says        {'secret': '6497cd41', 'count': 2, 'pid': 82}
  fork it into 3                                   489 ms
  fork 1 says            {'secret': '6497cd41', 'count': 3, 'pid': 82}
  fork 2 says            {'secret': '6497cd41', 'count': 4, 'pid': 82}
  fork 3 says            {'secret': '6497cd41', 'count': 5, 'pid': 82}
  pause the source                                 159 ms
  wake it                                          155 ms
  the source, awake      {'secret': '6497cd41', 'count': 3, 'pid': 82}

A template is built twice
  from nothing                                   14333 ms
  again                                            609 ms
 _______________________
< a layer is a snapshot >
 -----------------------
        \   ^__^
         \  (oo)\_______
            (__)\       )\/\
                ||----w |
                ||     ||

A sandbox that may reach example.com, and nothing else
  example.com          200
  www.wikipedia.org    curl: (35) TLS connect error: error:0A000419:SSL routines::tlsv1 alert access denied
  1.1.1.1              curl: (35) TLS connect error: error:0A000419:SSL routines::tlsv1 alert access denied
```

## Does it work?

Made for the virtax hackathon, in December 2026. On every push, [CI](.github/workflows/ci.yml) installs virtax on
servers of its own and runs **the tests of E2B's own SDKs, unchanged**, against sandbar on it.

| E2B's tests | pass | fail |
| - | -: | -: |
| Python SDK, sync and async | 403 | 2 |
| JavaScript SDK | 201 | 1 |

The three that fail are one feature: headers put into a sandbox's outgoing HTTPS requests. The 774 tests that also pass
without any server are left out of the count, as they say nothing of this one. So are 36 that E2B skips itself. The
tests are those of the sandbox, the API and the templates; not those of volumes and secrets, which sandbar does not
have.

**What if the gateway is killed?** [`ci/crash.py`](ci/crash.py) does that with `kill -9`, 32 times on every push, and
then uses the sandboxes through the same objects as before:

- *While it rests.* Those that ran go on, with their commands and their tokens. Those that slept wake with their memory.
  One whose time came while there was no gateway is gone, or asleep if it was to sleep. The next gateway answers after
  0.3 s.
- *While it makes 8 at once.* Each caller sends its request again with the same `Idempotency-Key`. In the end there are
  8 sandboxes, and virtax itself, asked past the gateway, has 8 machines.
- *In the middle of a pause, a wake or a boot.* The next `connect()` works at the first try, and the sandbox has its
  memory, or its files and variables.
- *In the middle of a kill.* The sandbox is gone, or runs as if it had not been asked for. It is never half of each.

**How long does a call take?** As E2B's released SDK sees it, on GitHub's free runners. Those are virtual machines with
4 CPUs, so every sandbox is one inside another. "One" is one call at a time: the lowest and the highest median of 22
runs of [`ci/smoke.py`](ci/smoke.py), each on a cluster of its own. "20 at once" is six runs of
[`ci/many.py`](ci/many.py): the time until the last of the 20 is done.

| ms | one | 20 at once |
| - | -: | -: |
| `Sandbox.create()` | 173 to 260 | 2353 to 3419 |
| the first command | 76 to 119 | 685 to 1018 |
| the next one | 13 to 59 | 104 to 200 |
| `pause()`, with its memory | 168 to 793 | 2594 to 5498 |
| `connect()`, which wakes it | 148 to 225 | 2306 to 2981 |
| `kill()` | 109 to 140 | 503 to 675 |
| `fork(count=4)` | 563 to 1022 | |
| `fork(count=20)` | 2667 to 7248 | |

Whatever writes memory to the disk varies most from server to server. In an earlier run there was one on which the median
of `pause()` was 2.7 s and one fork took 12 s.

A server with 16 GB is full with 30 sandboxes of 512 MB. The next one is refused with E2B's own
`ServiceBusyException`, the 30 go on, and there is room again as soon as some are killed.

## How it works

```
 E2B SDK ──https──▶ sandbard ──virtax API──▶ control ──▶ worker ──▶ machine
                    (gateway)                              │          ├─ envd (E2B's agent, unchanged)
                                                           │          └─ sandbar-guest (guest service)
                                                           └─ sandbar-metadata (host service, 169.254.169.254)
```

| E2B | virtax |
| - | - |
| template, snapshot | a **point** with envd, and the template's own server, already running in it |
| a cached layer of `Template.build()` | a point too |
| `Sandbox.create()` | a machine from the point, on a copy of its disk and a network of its own |
| `pause()`, `connect()` | **hibernate**, **wake** |
| `pause(mode="filesystem")` | stop, start |
| `fork(count=n)` | one capture, then n machines from that point |
| commands, files, public URLs | HTTP over virtax's **tunnel**, so a sandbox needs no route in |
| `network={...}` | the machine's **egress** rules, and for domains a **host service** |

**There is no database.** All that sandbar knows of a sandbox is in its machine's labels, which the cluster agrees on
together with the machine. A gateway that is killed and started again lists machines and has every sandbox, deadline
and piece of metadata back. Tokens are an HMAC of the sandbox's id, so they are not stored anywhere either.

One look is not enough, though. What the killed gateway had asked for, the cluster may agree on a moment *after* its
successor has looked. `ci/crash.py` found machines that ran on with nobody knowing, and a sandbox that was said to run
and had just been put to sleep. So the next gateway

- serves nobody until nothing has changed for a quarter of a second, and looks again a few times soon after;
- takes a machine over that comes late, or removes it when its sandbox has one by then or was killed;
- asks the cluster for the machine's record before each change to it, and waits for one that is on its way to sleep;
- finds that a sandbox is to go, as that is written on the machine before it is stopped, and sees to it.

**A fork has its own token.** A fork wakes with its source's memory, and in it envd still holds the source's token.
envd takes another one only when the VM's metadata service vouches for it by its hash. Firecracker has such a service
and virtax does not, so sandbar brings one as a host service. It asks the worker which machine a packet came from,
reads that machine's labels, and tells each fork its own hash. The gateway replaces the token before anybody else can
reach the fork.

**Any image is a template.** envd and the program that looks after it are a virtax guest service. The worker puts them
into the machine, so the image needs nothing of E2B or sandbar in it.

**A build's cache is made of running machines.** `Template.build()` runs its steps in a machine, through envd. After
steps that took a while a point is taken of the machine, named by a hash of the image, the size and every step so far.
The next build that starts the same way goes on from the last such point, with the memory it had: neither the steps nor
the boot run again. Points share what they have in common, so a layer costs what its steps changed. The finished
template is one more point, taken once the start command is ready. Tags are labels on it.

**A machine runs when its identity can be asked for.** What a fork asks first is who it is by now, and its network has
only just changed. sandbar's guest service listens to virtax's `after-start-from-point` and `after-wake` hooks, and
answers once the metadata service does. virtax holds the machine back until then.

**A copy leaves from ports of its own.** Linux picks the port a connection leaves from by a secret it draws as it boots,
and machines started from one point share it. So a sandbox with the address of one just killed left from the very port
that one did, its clock no further on. A far end that still remembered the old connection took the new one for something
late, and turned it away until the clock had caught up. Of 208 sandboxes made one after another, each connecting once to
the same place, 86 waited a second or more. The guest service now moves the lowest port by a random amount after every
start from a point, and of 293 it was one. A range the template chose itself stays.

**Domains are let out by name, on a network that knows addresses.** A sandbox that may reach `example.com` and nothing
else has every address denied, by virtax, outside the machine. In the machine, sandbar's guest service has the kernel
turn connections on ports 80 and 443 to a host service, which machines reach whatever their rules say. That reads the
name from the TLS hello or the request, holds it against the labels of the machine the connection came from, looks the
name up itself and goes there. What the sandbox could change is a convenience and nothing more: root in it can take the
turning away, and then reaches nothing at all. The rules are written to nf_tables over netlink, so an image needs no
program for them.

**Variables outlive memory.** envd has a sandbox's variables in its memory alone. Before a pause or a snapshot that
leaves the memory out, they are put on the disk, and the next boot is given them back.

**A request sent twice makes one sandbox.** With an `Idempotency-Key`, the sandbox's id is derived from the key. The
same request finds the sandbox it made before, also through a gateway that has restarted since.

## What it does not do

Refused with a 400 that says so, rather than left out in silence: header rules and egress proxies, volumes, a size other
than the template's, and AWS's and Google's own sign-ins to a registry (a user name and a password do).

One gateway serves a cluster at a time. A gateway that restarts in the middle of a template build loses the build and
keeps its layers.

## Run it

You need a server that virtax runs on: x86-64, KVM, Linux 6.17 or later. **It is taken over**, so use one you can
throw away.

```bash
ci/envd.sh bin                       # builds envd from E2B's source; needs Go 1.27
cargo build --release --target x86_64-unknown-linux-musl
cp target/x86_64-unknown-linux-musl/release/{sandbard,sandbar-guest,sandbar-metadata} bin/
ci/cluster.sh bin                    # virtax on this host, with sandbar's two services
ci/gateway.sh bin                    # the gateway, and the templates base and httpbin
ci/smoke.sh                          # E2B's released SDK, and how long each step takes
ci/smoke.sh examples/tour.py         # a server forked while it runs, a build from cache, a sandbox for one domain
ci/smoke.sh ci/crash.py              # the gateway is killed, again and again
ci/smoke.sh ci/many.py               # 20 at once, and then as many as there is room for
```

## Tests

`cargo test --workspace` needs no cluster. The gateway's tests run it over real connections against a cluster in
memory whose stand-in for envd guards its token as envd does.

`ci/turns.sh PATH_OF_sandbar-guest` tries the turning of connections against the kernel it runs on, in network
namespaces of its own.

`ci/e2b-tests.sh SDK NAME PATHS` runs the tests of one of E2B's own SDKs, unchanged, against a real cluster. Those that
passed are in [`ci/passing.txt`](ci/passing.txt), and CI fails when one of them does not any more.

## What was made during the hackathon

Everything in this repository: the gateway, the template builder, the guest service, the host service with its metadata
and its way out by name, and the CI that puts virtax on a fresh server and runs E2B's tests on it.

What was there before and is used as it is: virtax and its Rust SDK, E2B's envd, and E2B's SDKs with their tests.

## License

Apache-2.0. envd is E2B's, under Apache-2.0, and is built from their source: see [NOTICE](NOTICE).
