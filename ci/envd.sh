#!/usr/bin/env bash
# Builds E2B's envd, unchanged, from the commit in versions.env.
#
#   ci/envd.sh OUT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=ci/versions.env
. "$here/versions.env"
mkdir -p "$1"
out=$(cd "$1" && pwd)
source=$(mktemp -d)
trap 'rm -rf "$source"' EXIT
git clone -q --filter=blob:none --no-checkout https://github.com/e2b-dev/infra "$source"
git -C "$source" sparse-checkout set packages/envd packages/shared
git -C "$source" checkout -q "$E2B_INFRA_COMMIT"
cd "$source/packages/envd"
# Their workspace file names packages that are not fetched here.
GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/envd" .
cp "$source/LICENSE" "$out/envd.LICENSE"
