# sandbar

E2B's sandbox API on your own [virtax](https://virtax.dev) cluster. Code written for E2B's cloud runs unchanged: set
`E2B_DOMAIN` and `E2B_API_KEY`, and `Sandbox.create()` starts a microVM on your servers.

> **State, 30 December 2026:** made for the virtax hackathon and new. The gateway's tests pass against a cluster in
> memory. It has not yet run on a real virtax cluster; the CI workflow that does that, with E2B's own SDK tests, is in
> [`ci.yml`](.github/workflows/ci.yml), and its score will be here.

## How it works

```
 E2B SDK ──https──▶ sandbard ──virtax API──▶ control ──▶ worker ──▶ machine
                    (gateway)                              │          ├─ envd (E2B's agent, unchanged)
                                                           │          └─ sandbar-guest (guest service)
                                                           └─ sandbar-metadata (host service, 169.254.169.254)
```

| E2B | virtax |
| - | - |
| template, snapshot | a **point** with envd already running in it |
| `Sandbox.create()` | a machine from the point, on a copy of its disk and a network of its own |
| `pause()`, `connect()` | **hibernate**, **wake** |
| `pause(mode="filesystem")` | stop, start |
| `fork(count=n)` | one capture, then n machines from that point |
| commands, files, public URLs | HTTP over virtax's **tunnel**, so a sandbox needs no route in |
| `network={...}` | the machine's **egress** rules |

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

**A request sent twice makes one sandbox.** With an `Idempotency-Key`, the sandbox's id is derived from the key. The
same request finds the sandbox it made before, also through a gateway that has restarted since.

## What it does not do

Refused with a 400 that says so, rather than left out in silence: domains in `allowOut`, header rules and egress
proxies, volumes, and a size other than the template's. Building templates through the SDK is not there yet: use
`sandbard template`. One gateway serves a cluster at a time.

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
```

## Tests

`cargo test --workspace` needs no cluster. The gateway's tests run it over real connections against a cluster in
memory whose stand-in for envd guards its token as envd does.

`ci/e2b-tests.sh NAME PATHS` runs E2B's own SDK tests, unchanged, against a real cluster.

## License

Apache-2.0. envd is E2B's, under Apache-2.0, and is built from their source: see [NOTICE](NOTICE).
