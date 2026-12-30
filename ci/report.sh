#!/usr/bin/env bash
# What there is to know of a run that failed.
work=${SANDBAR_WORK:-$HOME/sandbar-cluster}
# shellcheck disable=SC1091
. "$work/cluster.env" 2>/dev/null
for what in "tail -n 200 $work/gateway.log" "vx node list" "vx machine list" "vx point list" "vx host-service list" \
  "vx guest-service list" "sudo find /var/lib/virtax -path */sandbar-metadata/log -exec tail -n 80 {} +" "sudo journalctl -u virtax-* -n 150 --no-pager" "sudo journalctl -u virtax-* -g room -n 20 --no-pager" "sudo dmesg --level=err,warn" "free -m" "df -h /"; do
  echo "::group::$what"
  # shellcheck disable=SC2086
  timeout 20 $what 2>&1 | sed -E 's/(API_KEY=|SECRET=|key: ).*/\1.../'
  echo "::endgroup::"
done
