#!/usr/bin/env bash
# Makes this host a virtax cluster of one server with sandbar's two services on it.
# It takes over the host's virtualization, network rules and an ssh key: for a machine that is thrown away.
#
#   ci/cluster.sh BIN     BIN has sandbar-guest, sandbar-metadata and envd
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=$(cd "$1" && pwd)
# shellcheck source=ci/versions.env
. "$here/versions.env"
releases=https://storage.googleapis.com/virtax-releases
work=${SANDBAR_WORK:-$HOME/sandbar-cluster}
mkdir -p "$work"
cd "$work"

route=$(ip -4 route get 1.1.1.1 | head -1)
card=$(sed -E 's/.* dev ([^ ]+).*/\1/' <<<"$route")
address=$(sed -E 's/.* src ([^ ]+).*/\1/' <<<"$route")

say() { printf '\n== %s\n' "$*"; }

say "the services' images, in a registry of this host's"
# A worker takes an image over plain HTTP from a private address, and this is one.
docker run -d --name sandbar-registry -p "127.0.0.1:5000:5000" -p "$address:5000:5000" registry:2 >/dev/null
tag=$(cat "$bin"/{sandbar-guest,sandbar-metadata,envd} | sha256sum | cut -c1-12)
for service in guest metadata; do
  docker build -q -f "$here/images/$service.Dockerfile" -t "localhost:5000/sandbar/$service:$tag" "$bin" >/dev/null
  docker push -q "localhost:5000/sandbar/$service:$tag"
done

say "ssh to this host, by which the installer works"
install -d -m 700 ~/.ssh
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519
grep -qsF "$(cat ~/.ssh/id_ed25519.pub)" ~/.ssh/authorized_keys || cat ~/.ssh/id_ed25519.pub >>~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
chmod go-w ~
sudo systemctl start ssh
ssh-keyscan -H "$address" 2>/dev/null >>~/.ssh/known_hosts
ssh -o BatchMode=yes "$USER@$address" sudo -n true

say "the network"
# Docker drops what it did not ask to be forwarded, and machines need their way out.
sudo sysctl -qw net.ipv4.conf.all.rp_filter=2
for way in -s -d; do sudo iptables -I FORWARD "$way" 10.64.0.0/10 -j ACCEPT; done

say "virtax $VIRTAX_VERSION"
for file in SHA256SUMS virtax-install-linux-x86_64; do
  curl -fsSLO --retry 3 "$releases/releases/$VIRTAX_VERSION/$file"
done
grep ' virtax-install-linux-x86_64$' SHA256SUMS | sha256sum -c
chmod +x virtax-install-linux-x86_64
rm -f cluster.toml
./virtax-install-linux-x86_64 init --example single-node
sed -i -E \
  -e "s/^version = .*/version = \"$VIRTAX_VERSION\"/" \
  -e "s/^ssh = .*/ssh = \"$USER@$address\"/" \
  -e "s/^outside = .*/outside = \"$card\"/" \
  -e "s/^size = .*/size = \"${SANDBAR_POOL:-24GiB}\"/" \
  -e "/^#/! s/192\.0\.2\.10/$address/g" cluster.toml
cat >>cluster.toml <<TOML

# envd asks 169.254.169.254 who it is, as it does under Firecracker.
[[cluster.host_services]]
name = "sandbar-metadata"
at = "169.254.169.254"
image = "$address:5000/sandbar/metadata:$tag"

# envd itself, in every machine that uses the service.
[[cluster.guest_services]]
name = "sandbar"
image = "$address:5000/sandbar/guest:$tag"
command = ["/bin/sandbar-guest", "serve"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
TOML
./virtax-install-linux-x86_64 up cluster.toml
curl -fsSL --retry 3 "$releases/install-vx.sh" | VIRTAX_VERSION=$VIRTAX_VERSION sh

umask 077
key=$(cat .virtax-state/api-key)
# shellcheck disable=SC2016
printf 'export VIRTAX_API=%s\nexport VIRTAX_API_KEY=%s\nexport PATH="$HOME/.local/bin:$PATH"\nexport SANDBAR_REGISTRY=%s\n' \
  "$address" "$key" "$address:5000" >cluster.env
# shellcheck disable=SC1091
. ./cluster.env
vx node list
# A disk comes from a public address, or from a registry the cluster keeps a credential for. This one asks for none, so
# any does.
openssl rand -hex 16 | vx registry-credential create "$address:5000" --username sandbar --password-stdin

say "sandbar's host service"
# This host is no machine, so it is told that nobody has its address: 404 is a service that works.
for _ in $(seq 60); do
  told=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://169.254.169.254/sandbar/exit || true)
  [ "$told" != 404 ] || exit 0
  sleep 0.5
done
echo "it does not answer: $told" >&2
"$here/report.sh"
exit 1
