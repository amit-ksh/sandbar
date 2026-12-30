"""Sandboxes one after another, many at once, and then as many as the server has room for.

ci/smoke.sh ci/many.py
"""

import asyncio
import statistics
import time
import uuid

from e2b import AsyncSandbox, SandboxQuery
from e2b.exceptions import ServiceBusyException

ONE_BY_ONE = 8
AT_ONCE = 20
# Far more than there is room for: it ends a run on a server that never says that it is full.
MOST = 400


async def timed(what):
    began = time.perf_counter()
    answer = await what
    return answer, (time.perf_counter() - began) * 1000


async def all_at_once(name, calls):
    began = time.perf_counter()
    done = await asyncio.gather(*(timed(call) for call in calls))
    whole = (time.perf_counter() - began) * 1000
    each = [took for _, took in done]
    print(f"{name:<34}{statistics.median(each):>10.0f}{max(each):>10.0f}{whole:>10.0f}")
    return [answer for answer, _ in done]


async def works(sandbox):
    said = await sandbox.commands.run(f"echo {sandbox.sandbox_id}")
    assert said.stdout == f"{sandbox.sandbox_id}\n", said


async def one_by_one():
    """A new sandbox soon has the address of one that is gone. Were it to leave from its ports too, whoever it connects to
    would take what it says for something late from the old one, and turn it away."""
    connect = "import socket; print(*socket.create_connection(('169.254.169.254', 80), 5).getsockname())"
    left = []
    for _ in range(ONE_BY_ONE):
        sandbox = await AsyncSandbox.create("base", timeout=60)
        said = await sandbox.commands.run(f'python3 -c "{connect}"')
        left.append(tuple(said.stdout.split()))
        await sandbox.kill()
    addresses = {address for address, _ in left}
    ports = [int(port) for _, port in left]
    print(f"{ONE_BY_ONE} one after another had {len(addresses)} addresses, and left from the ports {ports}\n")
    assert len(addresses) < ONE_BY_ONE, "no address came again, so this shows nothing"
    # Without ports of their own they are the same but for a few, as each has asked the metadata service a few times.
    assert max(ports) - min(ports) > 1000, "they leave from the same ports"


async def at_once():
    print(f"{AT_ONCE} at once, in ms{'median':>21}{'most':>10}{'all':>10}")
    made = await all_at_once("create", [AsyncSandbox.create("base", timeout=600) for _ in range(AT_ONCE)])
    await all_at_once("the first command", [works(sandbox) for sandbox in made])
    await all_at_once("the next one", [works(sandbox) for sandbox in made])
    await all_at_once("pause", [sandbox.pause() for sandbox in made])
    await all_at_once("connect, which wakes it", [sandbox.connect(timeout=600) for sandbox in made])
    await all_at_once("kill", [sandbox.kill() for sandbox in made[1:]])
    (forks,) = await all_at_once(f"fork one into {AT_ONCE}", [made[0].fork(count=AT_ONCE, timeout=600)])
    for fork in forks:
        assert isinstance(fork, AsyncSandbox), fork
    assert len({fork._envd_access_token for fork in forks}) == AT_ONCE, "two forks have one token"
    await asyncio.gather(*(works(fork) for fork in forks))
    await asyncio.gather(*(sandbox.kill() for sandbox in [made[0], *forks]))


async def until_full():
    mine = {"run": uuid.uuid4().hex}
    there, refused = [], None

    async def one():
        return await AsyncSandbox.create("base", timeout=900, metadata=mine, retries=0)

    began = time.perf_counter()
    while refused is None and len(there) < MOST:
        for made in await asyncio.gather(*(one() for _ in range(4)), return_exceptions=True):
            if isinstance(made, AsyncSandbox):
                there.append(made)
            else:
                refused = made
    took = time.perf_counter() - began
    assert refused is not None, f"{MOST} sandboxes, and the server is not full"
    print(f"\nThe server is full with {len(there)} sandboxes of 512 MB, made in {took:.1f} s. The next one is told:")
    print(f"  {type(refused).__name__}: {refused}")
    assert isinstance(refused, ServiceBusyException), repr(refused)

    # What was refused has left nothing, and what is there is as it was.
    pages = AsyncSandbox.list(query=SandboxQuery(metadata=mine))
    ids = []
    while pages.has_next:
        ids += [info.sandbox_id for info in await pages.next_items()]
    assert sorted(ids) == sorted(sandbox.sandbox_id for sandbox in there)
    for at in range(0, len(there), AT_ONCE):
        await asyncio.gather(*(works(sandbox) for sandbox in there[at : at + AT_ONCE]))
    print(f"  all {len(there)} answer")

    await asyncio.gather(*(sandbox.kill() for sandbox in there[:4]))
    began = time.perf_counter()
    while True:
        try:
            there.append(await one())
            break
        except ServiceBusyException:
            assert time.perf_counter() - began < 30, "four are gone, and there is no room for one"
            await asyncio.sleep(0.1)
    await works(there[-1])
    print(f"  four are killed, and {(time.perf_counter() - began) * 1000:.0f} ms later there is another one")
    for at in range(4, len(there), AT_ONCE):
        await asyncio.gather(*(sandbox.kill() for sandbox in there[at : at + AT_ONCE]))


async def main():
    await one_by_one()
    await at_once()
    await until_full()


asyncio.run(main())
