#!/usr/bin/env bash
# Runs E2B's own SDK tests, unchanged, against this host's gateway.
#
#   ci/e2b-tests.sh NAME PATH...     PATHs are within packages/python-sdk; the results go to results/NAME.xml
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=ci/versions.env
. "$here/versions.env"
work=${SANDBAR_WORK:-$HOME/sandbar-cluster}
name=$1
shift
results=$here/../results
mkdir -p "$results"
results=$(cd "$results" && pwd)
sdk=$work/e2b
if [ ! -d "$sdk" ]; then
  git clone -q --filter=blob:none --no-checkout https://github.com/e2b-dev/E2B "$sdk" || exit 2
  git -C "$sdk" sparse-checkout set packages/python-sdk packages/dockerfile-utils-python spec || exit 2
  git -C "$sdk" checkout -q "$E2B_SDK_COMMIT" || exit 2
fi
cd "$sdk/packages/python-sdk" || exit 2
# The paths may be patterns, which mean something only here.
# shellcheck disable=SC2048,SC2086
set -- $*
uv sync -q --frozen --group dev || exit 2
# shellcheck disable=SC1091
. "$work/client.env"
# How long one takes is E2B's to say, in each test and in pytest.ini. Nothing is left out here and nothing run twice.
uv run --no-sync pytest "$@" -n "${WORKERS:-4}" --junitxml="$results/$name.xml" -q -ra --tb=short
code=$?
# 1 is that a test failed, which is what the score is for. Anything else is that they did not run.
[ "$code" -le 1 ]
