"""Kills the gateway without a warning, starts it again, and holds what there is then against what there was before.

It is killed while it rests, while it makes sandboxes, and while it pauses, wakes, boots or kills one. The sandboxes are used
through the same objects before and after: a program that has them notices nothing but the calls that broke off. Whether
one is left over that the gateway does not know of, it cannot say itself, so virtax is asked.

    ci/smoke.sh ci/crash.py [resting] [making] [changing]
"""

import asyncio
import os
import pathlib
import re
import signal
import sys
import time
import uuid

import httpx
from e2b import AsyncSandbox, NotFoundException, SandboxQuery, SandboxState

HERE = pathlib.Path(__file__).resolve().parent
WORK = pathlib.Path(os.environ.get("SANDBAR_WORK") or pathlib.Path.home() / "sandbar-cluster")
TLS = os.environ["SSL_CERT_FILE"]
AT_ONCE = 8

# What it answers is in its memory and nowhere else.
SERVER = """
import http.server, json, secrets
state = {"secret": secrets.token_hex(8), "count": 0}
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        state["count"] += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(state).encode())
    def log_message(self, *a): pass
http.server.HTTPServer(("", 8000), Handler).serve_forever()
"""


def has_ended(pid):
    try:
        state = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        # It may also go between the opening of the file and the reading.
        return True
    return state in "ZX"


def kill_gateway():
    pid = int((WORK / "gateway.pid").read_text())
    os.kill(pid, signal.SIGKILL)
    while not has_ended(pid):
        time.sleep(0.001)


async def start_gateway():
    """Answers how long it took until the gateway answered, in milliseconds."""
    began = time.perf_counter()
    started = await asyncio.create_subprocess_exec(HERE / "serve.sh")
    assert await started.wait() == 0, "the gateway does not start again"
    return (time.perf_counter() - began) * 1000


async def ask(sandbox):
    async with httpx.AsyncClient(verify=TLS, timeout=20) as client:
        answer = await client.get(f"https://{sandbox.get_host(8000)}/")
        answer.raise_for_status()
        return answer.json()


async def with_server(**how):
    sandbox = await AsyncSandbox.create("base", **{"timeout": 600, **how})
    await sandbox.files.write("server.py", SERVER)
    await sandbox.commands.run("python3 server.py", background=True, timeout=0)
    await sandbox.commands.run("until curl -s -o /dev/null localhost:8000; do sleep 0.05; done")
    return sandbox, await ask(sandbox)


async def listed(**metadata):
    pages = AsyncSandbox.list(query=SandboxQuery(metadata=metadata))
    found = {}
    while pages.has_next:
        for info in await pages.next_items():
            assert info.sandbox_id not in found, "one sandbox is listed twice"
            found[info.sandbox_id] = info
    return found


async def on_the_cluster(what="machine", label="owner=sandbox"):
    """What virtax has, whatever the gateway says."""
    listing = f'. "{WORK}/cluster.env" && vx {what} list --label sandbar.{label}'
    asked = await asyncio.create_subprocess_exec("bash", "-c", listing, stdout=asyncio.subprocess.PIPE)
    told, _ = await asked.communicate()
    assert asked.returncode == 0
    return re.findall(r"^[a-z]+_[0-9a-f]{8,}", told.decode(), re.MULTILINE)


async def settled(count):
    """Answers how many machines there are now, and waits until there are as many as there should be."""
    now = len(await on_the_cluster())

    async def right():
        return len(await on_the_cluster()) == count

    await until(f"{count} machines on the cluster, of {now}", right)
    return now


async def until(what, holds, within=20):
    ends = time.monotonic() + within
    while not await holds():
        assert time.monotonic() < ends, f"not in {within} s: {what}"
        await asyncio.sleep(0.1)


def later(before, now, by=1):
    assert now == {**before, "count": before["count"] + by}, f"{before} went on as {now}"


async def at_rest():
    print("\nKilled while it rests")
    run = uuid.uuid4().hex
    mine = {"run": run}
    key = f"once-{run}"
    (runs, runs_said), (sleeps, sleeps_said), (naps, naps_said), off, keyed = await asyncio.gather(
        with_server(metadata={**mine, "what": "runs"}),
        with_server(metadata={**mine, "what": "sleeps"}),
        # Its time comes while there is no gateway, and then it is to be put to sleep, and woken by whoever calls.
        with_server(
            metadata={**mine, "what": "naps"}, timeout=12, lifecycle={"on_timeout": "pause", "auto_resume": True}
        ),
        AsyncSandbox.create("base", timeout=600, metadata={**mine, "what": "off"}, envs={"KEPT": "a variable"}),
        AsyncSandbox.create("base", timeout=600, metadata={**mine, "what": "keyed"}, idempotency_key=key),
    )
    fork = (await runs.fork(count=1, timeout=600))[0]
    assert isinstance(fork, AsyncSandbox), fork
    ends = await AsyncSandbox.create("base", timeout=5, metadata={**mine, "what": "ends"})
    due = time.monotonic() + 12
    talks = await runs.commands.run("i=0; while true; do echo $((i++)); sleep 0.1; done", background=True, timeout=0)
    await off.files.write("kept.txt", "a file")
    await asyncio.gather(sleeps.pause(), off.pause(mode="filesystem"))
    before = await listed(**mine)
    assert len(before) == 7, before

    kill_gateway()
    try:
        await ask(runs)
    except httpx.TransportError:
        pass
    else:
        raise AssertionError("the gateway was killed, and something answers")
    await asyncio.sleep(max(0.0, due - time.monotonic()))
    took = await start_gateway()
    print(f"  the next one answers after               {took:>6.0f} ms")

    # The same objects, with the tokens they had.
    later(runs_said, await ask(runs))
    later(runs_said, await ask(fork))
    assert (await fork.commands.run("echo here")).stdout == "here\n"
    assert talks.pid in {one.pid for one in await runs.commands.list()}, "a command went with the gateway"
    heard = []
    again = await runs.commands.connect(talks.pid, on_stdout=heard.append)
    await until("the command is heard again", lambda: asyncio.sleep(0, bool(heard)))
    await again.kill()
    print("  one that ran, and its fork               go on, with their commands")

    assert not await sleeps.is_running()
    await sleeps.connect(timeout=600)
    later(sleeps_said, await ask(sleeps))
    print("  one that slept                           wakes with its memory")

    await off.connect(timeout=600)
    assert await off.files.read("kept.txt") == "a file"
    assert (await off.commands.run("echo $KEPT")).stdout == "a variable\n"
    print("  one that was off                         boots, with its files and variables")

    async def gone():
        return ends.sandbox_id not in await listed(**mine)

    await until("the one whose time came is gone", gone)
    print("  one whose time came meanwhile            is gone")

    async def naps_now():
        return (await naps.get_info()).state == SandboxState.PAUSED

    await until("the one that is to sleep when its time comes sleeps", naps_now)
    later(naps_said, await ask(naps))
    print("  one that was to sleep when its time came sleeps, and wakes when it is called")

    same = await AsyncSandbox.create("base", timeout=600, metadata={**mine, "what": "keyed"}, idempotency_key=key)
    assert same.sandbox_id == keyed.sandbox_id, "a request sent twice made two sandboxes"
    print("  a request sent again                     finds the sandbox it made")

    after = await listed(**mine)
    assert set(after) == set(before) - {ends.sandbox_id}
    for sandbox_id, info in after.items():
        assert info.metadata == before[sandbox_id].metadata
        assert info.started_at == before[sandbox_id].started_at
    await settled(len(after))
    await asyncio.gather(*(AsyncSandbox.kill(sandbox_id) for sandbox_id in after))
    assert not await listed(**mine)
    await settled(0)


async def insist(what, within=60):
    """What a caller does whose call broke off: it sends the same again."""
    ends = time.monotonic() + within
    tries = 0
    while True:
        tries += 1
        try:
            return await what(), tries
        except Exception as error:
            if time.monotonic() > ends:
                raise AssertionError(f"not in {within} s: {error!r}") from error
            await asyncio.sleep(0.05)


async def while_it_makes(after_ms):
    run = uuid.uuid4().hex

    def make(number):
        async def once():
            return await AsyncSandbox.create(
                "base",
                timeout=600,
                metadata={"run": run},
                envs={"NUMBER": str(number)},
                idempotency_key=f"{run}-{number}",
                retries=0,
            )

        return insist(once)

    async def crash():
        await asyncio.sleep(after_ms / 1000)
        kill_gateway()
        return await start_gateway()

    *made, took = await asyncio.gather(*(make(number) for number in range(AT_ONCE)), crash())
    broke = sum(tries > 1 for _, tries in made)
    ids = {sandbox.sandbox_id for sandbox, _ in made}
    there = set(await listed(run=run))
    assert len(ids) == AT_ONCE
    assert there == ids, f"asked for {len(ids)} and there are {len(there)}"
    said = await asyncio.gather(*(sandbox.commands.run("echo $NUMBER") for sandbox, _ in made))
    assert [one.stdout for one in said] == [f"{number}\n" for number in range(AT_ONCE)], said
    machines = await settled(AT_ONCE)
    await asyncio.gather(*(sandbox.kill() for sandbox, _ in made))
    await settled(0)
    print(
        f"  after {after_ms:>4} ms: {broke} of {AT_ONCE} calls broke off and were sent again, {len(there)} sandboxes "
        f"on {AT_ONCE} machines, {machines - AT_ONCE} more came late and went; it answers after {took:.0f} ms"
    )


async def while_it_changes(what, after_ms):
    sandbox, said = await with_server(envs={"KEPT": "a variable"})
    await sandbox.files.write("kept.txt", "a file")
    if what in ("wake", "boot"):
        await sandbox.pause(mode="full" if what == "wake" else "filesystem")

    async def change():
        try:
            if what == "pause":
                await sandbox.pause(retries=0)
            elif what == "kill":
                await sandbox.kill(retries=0)
            else:
                await sandbox.connect(timeout=600, retries=0)
        except Exception:
            return "broke off"
        return "ended"

    async def crash():
        await asyncio.sleep(after_ms / 1000)
        kill_gateway()
        return await start_gateway()

    how, took = await asyncio.gather(change(), crash())
    try:
        state = (await sandbox.get_info(retries=0)).state.value
    except NotFoundException:
        state = "gone"
    print(f"  a {what:<5} after {after_ms:>4} ms: the call {how}, and it was {state} {took:.0f} ms later", end="")
    if what == "kill":
        # One that is half killed must not be there as one that is paused, as nothing would ever end that.
        assert state in ("gone", "running"), state
        # Nor may it run on until the next gateway finds that it was to go.
        assert state == "gone" or not await on_the_cluster(label="ends=0"), "it was to go, and nobody sees to it"
    else:
        # At the first try: whoever connects need not know that there was another gateway.
        await sandbox.connect(timeout=600, retries=0)
        if what == "boot":
            assert await sandbox.files.read("kept.txt") == "a file"
            assert (await sandbox.commands.run("echo $KEPT")).stdout == "a variable\n"
            print(", with its files and variables", end="")
        else:
            later(said, await ask(sandbox))
            # It can still be put to sleep and woken as any other.
            await sandbox.pause(retries=0)
            await sandbox.connect(timeout=600, retries=0)
            later(said, await ask(sandbox), 2)
            print(", with its memory", end="")
    await sandbox.kill()
    await settled(0)
    print()


async def making():
    print(f"\nKilled while it makes {AT_ONCE} sandboxes, each asked for with a key of its own")
    for after_ms in (20, 80, 130, 150, 170, 190, 200, 210, 230, 250, 350, 600, 900):
        await while_it_makes(after_ms)


async def changing():
    print("\nKilled while it changes one")
    for what, times in {
        "pause": (5, 10, 20, 40, 90, 160),
        "wake": (10, 40, 90, 160),
        "boot": (20, 150, 400, 800),
        "kill": (10, 40, 80, 110),
    }.items():
        for after_ms in times:
            await while_it_changes(what, after_ms)


async def main():
    parts = {"resting": at_rest, "making": making, "changing": changing}
    for name in sys.argv[1:] or parts:
        await parts[name]()
    disks, networks = await on_the_cluster("disk", "owner=piece"), await on_the_cluster("network", "owner=piece")
    print(f"\nNo machine is left. {len(disks)} disks and {len(networks)} networks without one wait for the sweep.")


asyncio.run(main())
