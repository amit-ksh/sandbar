#!/usr/bin/env bash
# Runs E2B's own SDK tests, unchanged, against this host's gateway.
#
#   ci/e2b-tests.sh SDK NAME PATH...     SDK is python or js. The PATHs are within its package, and the results go to
#                                        results/NAME.xml
#
# With a NAME that begins with `nowhere` they run against no server at all. What passes there says nothing of this one,
# and the score leaves it out.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=ci/versions.env
. "$here/versions.env"
work=${SANDBAR_WORK:-$HOME/sandbar-cluster}
sdk=$1 name=$2
shift 2
results=$here/../results
mkdir -p "$results" "$work"
results=$(cd "$results" && pwd)
code=$work/e2b
if [ ! -d "$code" ]; then
  git clone -q --filter=blob:none --no-checkout https://github.com/e2b-dev/E2B "$code" || exit 2
  git -C "$code" sparse-checkout set "packages/$sdk-sdk" "packages/dockerfile-utils-$sdk" spec || exit 2
  git -C "$code" checkout -q "$E2B_SDK_COMMIT" || exit 2
fi
package=$code/packages/$sdk-sdk
cd "$package" || exit 2
# The paths may be patterns, which mean something only here.
# shellcheck disable=SC2048,SC2086
set -- $*

# Nothing here has the key yet: what installs a package runs what is in it.
case $sdk in
python) uv sync -q --frozen --group dev ;;
js)
  pnpm=(npx -y "pnpm@$PNPM_VERSION")
  "${pnpm[@]}" install --silent --frozen-lockfile --filter e2b... &&
    "${pnpm[@]}" --dir "$code/packages/dockerfile-utils-js" exec tsdown --log-level error
  ;;
esac || exit 2

if [[ $name = nowhere* ]]; then
  export E2B_DOMAIN=nowhere.invalid E2B_API_KEY=e2b_0000000000000000000000000000000000000000
else
  # shellcheck disable=SC1091
  . "$work/client.env"
fi
# How long one takes is E2B's to say, in each test and in its configuration. Nothing is left out here and nothing run
# twice.
case $sdk in
python)
  uv run --no-sync pytest "$@" -n "${WORKERS:-4}" --junitxml="$results/$name.xml" -q -ra --tb=short --durations=5
  ;;
js)
  "${pnpm[@]}" exec vitest run "$@" --maxWorkers "${WORKERS:-4}" --reporter=default --reporter=junit \
    --outputFile.junit="$results/$name.xml"
  ;;
esac
done=$?
# 1 is that a test failed, which is what the score is for. Anything else is that they did not run.
[ "$done" -le 1 ] && [ -s "$results/$name.xml" ]
