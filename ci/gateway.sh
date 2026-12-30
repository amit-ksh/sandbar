#!/usr/bin/env bash
# Starts sandbard on this host's cluster with a certificate of its own for *.sandbar.localhost, and makes the templates
# E2B's tests use.
#
#   ci/gateway.sh BIN     BIN has sandbard
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=$(cd "$1" && pwd)
work=${SANDBAR_WORK:-$HOME/sandbar-cluster}
cd "$work"
# shellcheck disable=SC1091
. ./cluster.env
umask 077

# systemd-resolved answers 127.0.0.1 for any name under localhost, so sandboxes' names need no DNS.
domain=sandbar.localhost
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=sandbar CI" \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$domain" -keyout tls.key -out tls.csr 2>/dev/null
openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -out tls.pem \
  -extfile <(printf 'subjectAltName=DNS:%s,DNS:*.%s\nbasicConstraints=CA:FALSE' "$domain" "$domain") 2>/dev/null
cat /etc/ssl/certs/ca-certificates.crt ca.pem >bundle.pem

cat >gateway.env <<ENV
export SANDBAR_DOMAIN=$domain
export SANDBAR_API_KEY=e2b_$(openssl rand -hex 20)
export SANDBAR_SECRET=$(openssl rand -hex 32)
export SANDBAR_LISTEN=127.0.0.1:3000
export SANDBAR_LISTEN_TLS=127.0.0.1:443
export SANDBAR_CERTIFICATE=$work/tls.pem
export SANDBAR_KEY=$work/tls.key
ENV
# shellcheck disable=SC1091
. ./gateway.env
cat >client.env <<ENV
export E2B_DOMAIN=$SANDBAR_DOMAIN
export E2B_API_KEY=$SANDBAR_API_KEY
export SSL_CERT_FILE=$work/bundle.pem
export REQUESTS_CA_BUNDLE=$work/bundle.pem
export NODE_EXTRA_CA_CERTS=$work/ca.pem
ENV

make_template() {
  local template=$1 image="localhost:5000/templates/$1:1"
  shift
  docker build -q -f "$here/templates/$template.Dockerfile" -t "$image" "$here/templates" >/dev/null
  docker save "$image" -o template.tar
  docker run --rm --network container:sandbar-registry -v "$PWD/template.tar:/image.tar:ro" \
    gcr.io/go-containerregistry/crane:v0.22.1 push --insecure /image.tar "$image" >/dev/null
  rm template.tar
  echo "template $template: $(time "$bin/sandbard" template "$template" "$SANDBAR_REGISTRY/templates/$template:1" "$@")"
}
make_template base --memory-mb 512
make_template httpbin --memory-mb 256 --ready-port 8080 -- /bin/go-httpbin -port 8080

sudo setcap cap_net_bind_service=+ep "$bin/sandbard"
nohup "$bin/sandbard" serve >gateway.log 2>&1 &
echo $! >gateway.pid
[ -z "${GITHUB_ACTIONS:-}" ] || echo "::add-mask::$SANDBAR_API_KEY"
for _ in $(seq 100); do
  curl -fsS -o /dev/null --cacert ca.pem "https://api.$domain/health" 2>/dev/null && exit 0
  sleep 0.1
done
cat gateway.log
exit 1
