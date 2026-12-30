"""The whole way once with E2B's released SDK, and how long each step takes, as the caller sees it."""

import contextlib
import statistics
import time

from e2b import Sandbox

took = {}


@contextlib.contextmanager
def timed(step):
    began = time.perf_counter()
    yield
    took.setdefault(step, []).append((time.perf_counter() - began) * 1000)


def main():
    for _ in range(5):
        with timed("create"):
            sandbox = Sandbox.create("base", timeout=120)
        try:
            with timed("first command"):
                assert sandbox.commands.run("echo $((6 * 7))").stdout == "42\n"
            with timed("next command"):
                assert sandbox.commands.run("whoami").stdout == "user\n"
            with timed("write and read a file"):
                sandbox.files.write("a.txt", "kept")
                assert sandbox.files.read("a.txt") == "kept"

            # Something that is in memory alone.
            sandbox.commands.run("sleep 1000", background=True)
            with timed("pause"):
                sandbox.pause()
            assert not sandbox.is_running()
            with timed("resume"):
                sandbox.connect(timeout=120)
            assert "sleep 1000" in sandbox.commands.run("ps -ef").stdout

            with timed("fork into 4"):
                forks = sandbox.fork(count=4, timeout=120)
            try:
                for fork in forks:
                    assert isinstance(fork, Sandbox), fork
                    assert fork.files.read("a.txt") == "kept"
                    assert "sleep 1000" in fork.commands.run("ps -ef").stdout
                tokens = {one._envd_access_token for one in [sandbox, *forks]}
                assert len(tokens) == 5, "two sandboxes have one token"
            finally:
                for fork in forks:
                    if isinstance(fork, Sandbox):
                        fork.kill()
        finally:
            with timed("kill"):
                sandbox.kill()
    print(f"{'step':<24}{'median ms':>10}{'most ms':>10}")
    for step, times in took.items():
        print(f"{step:<24}{statistics.median(times):>10.0f}{max(times):>10.0f}")


main()
