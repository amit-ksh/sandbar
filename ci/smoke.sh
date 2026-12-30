#!/usr/bin/env bash
# The whole way once, with E2B's released SDK, and how long each step takes.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=${SANDBAR_WORK:-$HOME/sandbar-cluster}
# shellcheck disable=SC1091
. "$work/client.env"
uv run -q --no-project --with e2b==2.68.1 python "$here/smoke.py"
