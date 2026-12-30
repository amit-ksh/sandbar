# sandbar

E2B's sandbox API on your own [virtax](https://virtax.dev) cluster. Code written for E2B's cloud runs unchanged: set
`E2B_DOMAIN` and `E2B_API_KEY`, and `Sandbox.create()` starts a microVM on your servers.

Made for the virtax hackathon, in December 2026. On every push, [CI](.github/workflows/ci.yml) installs virtax on
servers of its own and runs **E2B's own SDK tests, unchanged**, against sandbar on it: **403 of 405 pass**. The two that
do not are one feature, in the sync and the async SDK: headers put into a sandbox's outgoing HTTPS requests. The 223
tests that also pass without any server are left out of the count, as they say nothing of this one. The tests are those
of the sandbox, the API, the templates; not those of volumes and secrets, which sandbar does not have.

How long a call takes, as E2B's released SDK sees it. These are the medians of five runs of `ci/smoke.py`, each on a
cluster of its own, on GitHub's free runners. Those are virtual machines, so every sandbox is one inside another.

| | ms |
| - | -: |
| `Sandbox.create()` | 177 to 234 |
| the first command | 78 to 117 |
| the next one | 15 to 54 |
| `pause()`, with its memory | 182 to 574 |
| `connect()`, which wakes it | 150 to 230 |
| `fork(count=4)` | 600 to 1103 |
| `kill()` | 112 to 137 |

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

Refused with a 400 that says so, rather than left out in silence: header rules and egress proxies, volumes, a size other than the template's, and AWS's and Google's own sign-ins to a registry (a user name and
a password do). One gateway serves a cluster at a time. A gateway that restarts in the middle of a template build loses
the build and keeps its layers.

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
```

[`examples/tour.py`](examples/tour.py) is the place to start. It is plain E2B code.

## Tests

`cargo test --workspace` needs no cluster. The gateway's tests run it over real connections against a cluster in
memory whose stand-in for envd guards its token as envd does.

`ci/turns.sh PATH_OF_sandbar-guest` tries the turning of connections against the kernel it runs on, in network
namespaces of its own.

`ci/e2b-tests.sh NAME PATHS` runs E2B's own SDK tests, unchanged, against a real cluster. Those that passed are in
[`ci/passing.txt`](ci/passing.txt), and CI fails when one of them does not any more.

## What was made during the hackathon

Everything in this repository: the gateway, the template builder, the guest service, the host service with its metadata
and its way out by name, and the CI that puts virtax on a fresh server and runs E2B's tests on it.

What was there before and is used as it is: virtax and its Rust SDK, E2B's envd, and E2B's SDK with its tests.

## License

Apache-2.0. envd is E2B's, under Apache-2.0, and is built from their source: see [NOTICE](NOTICE).
