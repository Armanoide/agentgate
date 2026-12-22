#!/bin/bash
# Throwaway OpenBao sandbox on the dind test daemon, mirroring prod's mTLS listener
# (:3021 flags: client cert required + CA-verified). `up` prints KEY=VALUE for
# the integration test; `down` removes container and volume — nothing survives.
set -euo pipefail

# dind daemon, not host docker — published ports are reachable as dind:<port>
export DOCKER_HOST="${AGENTGATE_TEST_DOCKER_HOST:-tcp://dind:2375}"

CMD="${1:?usage: openbao_sandbox.sh up|down <sandbox-dir> [container]}"
SANDBOX="${2:?sandbox dir required}"

if [ "$CMD" = "down" ]; then
    NAME="${3:?container name required}"
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker volume rm "$NAME" >/dev/null 2>&1 || true
    rm -rf "$SANDBOX"
    exit 0
fi

NAME="agentgate-test-bao-$(date +%s)-$$"
VOLUME="$NAME"
# up failing after docker run would otherwise leave the container behind
trap 'if [ $? -ne 0 ]; then
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker rm -f "$NAME-helper" >/dev/null 2>&1 || true
    if [ -n "${VOLUME:-}" ]; then docker volume rm "$VOLUME" >/dev/null 2>&1 || true; fi
    rm -rf "$SANDBOX"
fi' EXIT

# The certs are generated locally (the test reads them back); the vault's
# config + server material is copied into the dind container through a
# throwaway helper — no host path is needed anywhere.
mkdir -p "$SANDBOX"
cd "$SANDBOX"

# One CA for everything: signs the server cert and is the client-CA of the listener.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout ca.key -out ca.crt \
    -subj "/CN=agentgate-sandbox-ca" 2>/dev/null

openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
    -subj "/CN=dind" 2>/dev/null
printf 'subjectAltName=DNS:dind,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -days 1 -set_serial 1 \
    -extfile server.ext -out server.crt 2>/dev/null

# The gateway's unique identity — CN=agentgate, declared in auth/cert below.
openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr \
    -subj "/CN=agentgate" 2>/dev/null
printf 'extendedKeyUsage=clientAuth\n' > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -days 1 -set_serial 2 \
    -extfile client.ext -out client.crt 2>/dev/null
chmod 600 ca.key server.key client.key

cat > openbao.hcl <<HCL_EOF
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
HCL_EOF

TLS=(--cert "$SANDBOX/client.crt" --key "$SANDBOX/client.key" --cacert "$SANDBOX/ca.crt")

# Helper container: vault files land in the named volume via docker cp
# (the sandbox dir is local — the dind daemon never sees it).
docker volume create "$VOLUME" >/dev/null
docker run -d --name "$NAME-helper" -v "$VOLUME:/openbao/sandbox" --user 0 alpine:3 sh -c "sleep infinity" >/dev/null
for f in openbao.hcl server.crt server.key ca.crt; do
    docker cp "$SANDBOX/$f" "$NAME-helper:/openbao/sandbox/$f"
done
docker rm -f "$NAME-helper" >/dev/null

# Default CMD of the image is `server -dev` (bind conflict) — override mandatory.
RUN_OK=0
for PORT in $(seq 18200 18204); do
    if docker run -d --name "$NAME" --user 0 -e BAO_SKIP_DROP_ROOT=1 \
        -v "$VOLUME:/openbao/sandbox" \
        -p "$PORT:8200" openbao/openbao:2.7 \
        server -config=/openbao/sandbox/openbao.hcl >/dev/null; then
        RUN_OK=1
        break
    fi
    docker rm -f "$NAME" >/dev/null 2>&1 || true
done
[ "$RUN_OK" = 1 ] || { docker rm -f "$NAME" >/dev/null 2>&1 || true; echo "docker run failed on ports 18200-18204" >&2; exit 1; }

ADDR="https://${AGENTGATE_TEST_HOST:-dind}:$PORT"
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
