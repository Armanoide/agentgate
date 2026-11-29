#!/bin/bash
# Throwaway OpenBao sandbox on the docker host, mirroring prod's mTLS listener
# (:3021 flags: client cert required + CA-verified). `up` prints KEY=VALUE for
# the integration test; `down` removes container and dir — nothing survives.
set -euo pipefail

CMD="${1:?usage: openbao_sandbox.sh up|down <sandbox-dir> [container]}"
SANDBOX="${2:?sandbox dir required}"

if [ "$CMD" = "down" ]; then
    ssh-host "docker rm -f ${3:?container name required}" >/dev/null 2>&1 || true
    rm -rf "$SANDBOX"
    exit 0
fi

APP_MOUNT="$HOME/app"
NAME="agentgate-bao-$(date +%s)-$$"
# up failing after docker run would otherwise leave the container on the host
trap '[ $? -ne 0 ] && ssh-host "docker rm -f $NAME" || true' EXIT

mkdir -p "$SANDBOX"
cd "$SANDBOX"

# One CA for everything: signs the server cert and is the client-CA of the listener.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout ca.key -out ca.crt \
    -subj "/CN=agentgate-sandbox-ca" 2>/dev/null

openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
    -subj "/CN=host.docker.internal" 2>/dev/null
printf 'subjectAltName=DNS:host.docker.internal,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -days 1 -set_serial 1 \
    -extfile server.ext -out server.crt 2>/dev/null

# The gateway's unique identity — CN=agentgate, declared in auth/cert below.
openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr \
    -subj "/CN=agentgate" 2>/dev/null
printf 'extendedKeyUsage=clientAuth\n' > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -days 1 -set_serial 2 \
    -extfile client.ext -out client.crt 2>/dev/null
chmod 600 ca.key server.key client.key

cat > openbao.hcl <<EOF
ui = false
api_addr = "https://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"
storage "raft" { path = "/openbao/sandbox/data" }
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/openbao/sandbox/server.crt"
  tls_key_file = "/openbao/sandbox/server.key"
  tls_client_ca_file = "/openbao/sandbox/ca.crt"
  tls_require_and_verify_client_cert = true
}
EOF

# The sandbox dir lives under the shared app mount — docker sees it on the host.
HOST_APP=""
for CID in $(ssh-host "docker ps --format '{{.Names}}'"); do
    SRC=$(ssh-host "docker inspect $CID --format '{{range .Mounts}}{{if eq .Destination \"$APP_MOUNT\"}}{{.Source}}{{end}}{{end}}'")
    if [ -n "$SRC" ]; then HOST_APP=$SRC; break; fi
done
[ -n "$HOST_APP" ] || { echo "cannot map $APP_MOUNT to a host path" >&2; exit 1; }
HOST_SANDBOX="$HOST_APP${SANDBOX#"$APP_MOUNT"}"

TLS=(--cert "$SANDBOX/client.crt" --key "$SANDBOX/client.key" --cacert "$SANDBOX/ca.crt")

# Default CMD of the image is `server -dev` (bind conflict) — override mandatory.
RUN_OK=0
for PORT in $(seq 18200 18204); do
    if ssh-host "docker run -d --name $NAME --user 0 -e BAO_SKIP_DROP_ROOT=1 \
        -v $HOST_SANDBOX:/openbao/sandbox \
        -p 127.0.0.1:$PORT:8200 openbao/openbao:2.7 \
        server -config=/openbao/sandbox/openbao.hcl" >/dev/null; then
        RUN_OK=1
        break
    fi
done
[ "$RUN_OK" = 1 ] || { echo "docker run failed on ports 18200-18204" >&2; exit 1; }

ADDR="https://host.docker.internal:$PORT"
READY=0
for _ in $(seq 1 60); do
    if curl -sf "${TLS[@]}" "$ADDR/v1/sys/seal-status" >/dev/null 2>&1; then READY=1; break; fi
    sleep 1
done
[ "$READY" = 1 ] || { echo "vault never became ready" >&2; exit 1; }

INIT=$(curl -sf "${TLS[@]}" -XPOST -d '{"secret_shares":1,"secret_threshold":1}' "$ADDR/v1/sys/init")
KEY=$(printf '%s' "$INIT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["keys"][0])')
ROOT=$(printf '%s' "$INIT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["root_token"])')
curl -sf "${TLS[@]}" -XPOST -d "{\"key\":\"$KEY\"}" "$ADDR/v1/sys/unseal" >/dev/null

ROOTED=(-H "X-Vault-Token: $ROOT")
curl -sf "${TLS[@]}" "${ROOTED[@]}" -XPOST -d '{"type":"cert"}' "$ADDR/v1/sys/auth/cert" >/dev/null
curl -sf "${TLS[@]}" "${ROOTED[@]}" -XPOST -d '{"type":"ssh"}' "$ADDR/v1/sys/mounts/ssh" >/dev/null
# OpenBao 2.x: the ssh engine needs an internal CA generated before signing.
curl -sf "${TLS[@]}" "${ROOTED[@]}" -XPOST -d '{"type":"internal","key_type":"ed25519"}' "$ADDR/v1/ssh/config/ca" >/dev/null

# sign-only: exactly one path, update capability — nothing else.
curl -sf "${TLS[@]}" "${ROOTED[@]}" -XPOST \
    -d '{"policy":"path \"ssh/sign/ssh-client-sign\" { capabilities = [\"update\"] }"}' \
    "$ADDR/v1/sys/policies/acl/sign-only" >/dev/null

curl -sf "${TLS[@]}" "${ROOTED[@]}" -XPOST \
    -d '{"key_type":"ca","allowed_users":"agent","ttl":"600s","allow_user_certificates":true}' \
    "$ADDR/v1/ssh/roles/ssh-client-sign" >/dev/null

python3 -c 'import json;print(json.dumps({"certificate":open("client.crt").read(),"policies":"sign-only","token_ttl":"1h"}))' > cert-entry.json
curl -sf "${TLS[@]}" "${ROOTED[@]}" -XPOST -d @cert-entry.json \
    "$ADDR/v1/auth/cert/certs/agentgate" >/dev/null

echo "NAME=$NAME"
echo "PORT=$PORT"
echo "ROOT=$ROOT"
