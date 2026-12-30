#!/usr/bin/env bash
# Runs a script with E2B's released SDK against the gateway: the whole way once and how long each step takes, or the one
# that is named.
#   ci/smoke.sh [SCRIPT [ARGUMENT...]]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=${SANDBAR_WORK:-$HOME/sandbar-cluster}
# shellcheck disable=SC1091
. "$work/client.env"
uv run -q --no-project --with e2b==2.68.1 python "${@:-$here/smoke.py}"
