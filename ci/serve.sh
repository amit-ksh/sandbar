#!/usr/bin/env bash
# Starts the gateway that ci/gateway.sh has set up, and waits until it answers. Its process is in gateway.pid.
set -euo pipefail
work=${SANDBAR_WORK:-$HOME/sandbar-cluster}
cd "$work"
# shellcheck disable=SC1091
. ./cluster.env
# shellcheck disable=SC1091
. ./gateway.env
nohup "$SANDBAR_BIN" serve >>gateway.log 2>&1 </dev/null &
echo $! >gateway.pid
for _ in $(seq 1200); do
  curl -fsS -o /dev/null --cacert ca.pem "https://api.$SANDBAR_DOMAIN/health" 2>/dev/null && exit 0
  kill -0 "$(cat gateway.pid)" 2>/dev/null || break
  sleep 0.05
done
tail -n 100 gateway.log
exit 1
