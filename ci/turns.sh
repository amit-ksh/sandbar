#!/usr/bin/env bash
# Tries against this host's kernel that connections are turned as a sandbox's rules say.
#   ci/turns.sh PATH_OF_sandbar-guest
#
# It makes two network namespaces, a sandbox and the world around it, so nothing of the host's own network changes. It
# needs root, or a host that lets anybody make namespaces.
set -euo pipefail
guest=$(realpath "$1")
if [ "${2:-}" != inside ]; then
  as=(--map-root-user)
  [ "$(id -u)" != 0 ] || as=()
  exec unshare "${as[@]}" --net --mount --pid --fork --kill-child --mount-proc bash "$0" "$guest" inside
fi

work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
: >"$work/text"
# Every connection is told where it came out.
cat >"$work/server.py" <<'PY'
import http.server, sys, threading

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        address, port = self.connection.getsockname()
        told = open(sys.argv[1]).read() if self.path == "/sandbar/exit" else f"{address}:{port}"
        self.send_response(200)
        self.send_header("Content-Length", str(len(told)))
        self.end_headers()
        self.wfile.write(told.encode())
    def log_message(self, *a): pass

servers = [http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler) for port in (80, 443, 8000, 3080, 3443)]
open(sys.argv[2], "w").close()
for server in servers[1:]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
servers[0].serve_forever()
PY

unshare --net sleep 300 &
world=$!
until [ "$(readlink "/proc/$world/ns/net")" != "$(readlink /proc/self/ns/net)" ]; do sleep 0.01; done
in_world() { nsenter --target "$world" --net "$@"; }
ip link add eth0 type veth peer name w0 netns "$world"
ip address add 10.64.0.2/24 dev eth0
ip link set lo up
ip link set eth0 up
in_world ip address add 10.64.0.1/24 dev w0
in_world ip link set lo up
in_world ip link set w0 up
for address in 169.254.169.254 1.1.1.1 2.2.2.2 10.9.9.9; do in_world ip address add "$address/32" dev lo; done
ip route add default via 10.64.0.1
in_world python3 "$work/server.py" "$work/text" "$work/world" &
python3 "$work/server.py" "$work/text" "$work/sandbox" &
for _ in $(seq 500); do [ -e "$work/world" ] && [ -e "$work/sandbox" ] && break; sleep 0.01; done

failed=0
turns() {
  printf '%s' "$1" >"$work/text"
  "$guest" turns "$1" >/dev/null
}
comes_out() {
  local at
  at=$(curl -sS --noproxy '*' --max-time 3 "http://$1/" 2>&1) || true
  if [ "$at" = "$2" ]; then echo "  $1 -> $at"; else echo "  $1 -> $at, and not $2"; failed=1; fi
}
ports=$'port 80 3080\nport 443 3443\n'

echo "without rules"
turns ''
comes_out 2.2.2.2:80 2.2.2.2:80
echo "all but one address"
turns $'name example.com\ndirect 1.1.1.1/32\nturned 0.0.0.0/0\n'"$ports"
comes_out 2.2.2.2:80 169.254.169.254:3080
comes_out 2.2.2.2:443 169.254.169.254:3443
comes_out 2.2.2.2:8000 2.2.2.2:8000
comes_out 1.1.1.1:443 1.1.1.1:443
comes_out 169.254.169.254:80 169.254.169.254:80
comes_out 10.64.0.2:80 10.64.0.2:80
comes_out 127.0.0.1:443 127.0.0.1:443
echo "one block, in the place of what was there"
turns $'name example.com\nturned 10.0.0.0/8\n'"$ports"
comes_out 2.2.2.2:80 2.2.2.2:80
comes_out 10.9.9.9:443 169.254.169.254:3443
echo "none again"
turns ''
comes_out 10.9.9.9:443 10.9.9.9:443
echo "rules the host service does not go by yet"
if "$guest" turns "$ports" >/dev/null 2>&1; then echo "  were taken for done"; failed=1; else echo "  are waited for"; fi
exit "$failed"
