"""Adds up JUnit files into one table, and holds it against the tests that are known to pass.

What also passes in nowhere.xml, which is of a run against no server, is left out: it says nothing of this one.

    python ci/score.py RESULTS_DIR [--expect ci/passing.txt] [--write ci/passing.txt]
"""

import argparse
import collections
import pathlib
import sys
import xml.etree.ElementTree as ElementTree


def outcome(case):
    for child in case:
        if child.tag in ("failure", "error"):
            return "failed", (child.get("message") or "").splitlines()[:1]
        if child.tag == "skipped":
            return "skipped", [child.get("message") or ""]
    return "passed", []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=pathlib.Path)
    parser.add_argument("--expect", type=pathlib.Path)
    parser.add_argument("--write", type=pathlib.Path)
    asked = parser.parse_args()

    tests, nowhere = {}, {}
    for file in sorted(asked.results.rglob("*.xml")):
        into = nowhere if file.name == "nowhere.xml" else tests
        for case in ElementTree.parse(file).iter("testcase"):
            into[f"{case.get('classname')}::{case.get('name')}"] = outcome(case)
    alone = {name for name, (state, _) in nowhere.items() if state == "passed"} & set(tests)
    tests = {name: how for name, how in tests.items() if name not in alone}
    if not tests:
        sys.exit("no results: the tests did not run")

    areas = collections.defaultdict(collections.Counter)
    for name, (state, _) in tests.items():
        parts = name.split("::")[0].split(".")
        areas[".".join(parts[1:4]) if len(parts) > 2 else parts[-1]][state] += 1
    print("| E2B's tests | passed | failed | skipped |\n| - | -: | -: | -: |")
    total = collections.Counter()
    for area, count in sorted(areas.items()):
        total += count
        print(f"| {area} | {count['passed']} | {count['failed']} | {count['skipped']} |")
    print(f"| **all** | **{total['passed']}** | **{total['failed']}** | **{total['skipped']}** |")

    if alone:
        print(f"\n{len(alone)} more pass without any server, and are not counted.")

    failed = {name: why for name, (state, why) in sorted(tests.items()) if state == "failed"}
    if failed:
        print(f"\n<details><summary>{len(failed)} failed</summary>\n")
        for name, why in failed.items():
            print(f"- `{name}`: {(why or [''])[0][:200]}")
        print("\n</details>")

    passed = {name for name, (state, _) in tests.items() if state == "passed"}
    if asked.write:
        asked.write.write_text("".join(f"{name}\n" for name in sorted(passed)), encoding="utf-8", newline="\n")
    if asked.expect and asked.expect.exists():
        lost = sorted(set(asked.expect.read_text(encoding="utf-8").split("\n")) - passed - {""})
        if lost:
            print("\nThese passed before:\n" + "\n".join(f"- `{name}`" for name in lost))
            sys.exit(1)


main()
