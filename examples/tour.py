"""A tour of what a sandbox can do. It is written for E2B, and knows nothing of sandbar or virtax.

    export E2B_DOMAIN=... E2B_API_KEY=...
    uv run --no-project --with e2b==2.68.1 examples/tour.py
"""

import contextlib
import json
import time
import urllib.request

from e2b import CommandExitException, Sandbox, Template

# A server with something in its memory that is nowhere else.
SERVER = """
import http.server, json, os, secrets
state = {"secret": secrets.token_hex(4), "count": 0}
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        state["count"] += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({**state, "pid": os.getpid()}).encode())
    def log_message(self, *a): pass
http.server.HTTPServer(("", 8000), Handler).serve_forever()
"""


@contextlib.contextmanager
def step(what):
    began = time.perf_counter()
    yield
    print(f"  {what:<44}{(time.perf_counter() - began) * 1000:>8.0f} ms")


def ask(sandbox):
    with urllib.request.urlopen(f"https://{sandbox.get_host(8000)}/", timeout=20) as answer:
        return json.load(answer)


def memory():
    print("\nA server is forked while it runs")
    with step("create a sandbox"):
        sandbox = Sandbox.create("base", timeout=300)
    forks = []
    try:
        sandbox.files.write("server.py", SERVER)
        sandbox.commands.run("python3 server.py", background=True)
        sandbox.commands.run("until curl -s -o /dev/null localhost:8000; do sleep 0.05; done")
        first = ask(sandbox)
        print(f"  the source says        {first}")
        with step("fork it into 3"):
            forks = sandbox.fork(count=3, timeout=300)
        for number, fork in enumerate(forks, 1):
            # Each goes on from the same memory, and from then on by itself.
            for _ in range(number):
                told = ask(fork)
            print(f"  fork {number} says            {told}")
            assert told == {**first, "count": first["count"] + number}
        with step("pause the source"):
            sandbox.pause()
        with step("wake it"):
            sandbox.connect(timeout=300)
        told = ask(sandbox)
        print(f"  the source, awake      {told}")
        assert told == {**first, "count": first["count"] + 1}
    finally:
        for one in [sandbox, *forks]:
            one.kill()


def templates():
    print("\nA template is built twice")

    def build(**how):
        # A new one each time: the SDK notes `skip_cache` in the template it is given, and it stays there.
        template = (
            Template()
            .from_image("ubuntu:22.04")
            .run_cmd("apt-get update -q && apt-get install -qy cowsay", user="root")
            .set_envs({"PATH": "/usr/games:/usr/bin:/bin"})
        )
        Template.build(template, "tour", cpu_count=1, memory_mb=1024, **how)

    with step("from nothing"):
        build(skip_cache=True)
    with step("again"):
        began = time.perf_counter()
        build()
        assert time.perf_counter() - began < 8, "nothing came from the cache"
    sandbox = Sandbox.create("tour", timeout=60)
    try:
        print(sandbox.commands.run("cowsay a layer is a snapshot").stdout)
    finally:
        sandbox.kill()


def network():
    print("A sandbox that may reach example.com, and nothing else")
    allowed = {"allow_out": ["example.com"], "deny_out": ["0.0.0.0/0"]}
    sandbox = Sandbox.create("base", timeout=60, network=allowed)
    try:
        for host in ["example.com", "www.wikipedia.org", "1.1.1.1"]:
            try:
                told = sandbox.commands.run(f"curl -sS --max-time 10 -o /dev/null -w '%{{http_code}}' https://{host}")
                told = told.stdout
            except CommandExitException as error:
                told = error.stderr.strip()
            print(f"  {host:<20} {told}")
            assert (told == "200") == (host == "example.com"), told
    finally:
        sandbox.kill()


memory()
templates()
network()
