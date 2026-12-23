#!/bin/bash
# Throwaway Postgres 16 sandbox on the dind test daemon, mirroring prod's
# deployment shape (postgres:16 container beside the gateway). `up` prints
# NAME=/PORT= KEY=VALUE for the integration test; `down` removes container
# and dir — nothing survives.
set -euo pipefail

# dind daemon, not host docker — published ports are reachable as dind:<port>
export DOCKER_HOST="${AGENTGATE_TEST_DOCKER_HOST:-tcp://dind:2375}"

CMD="${1:?usage: postgres_sandbox.sh up|down <sandbox-dir> [container]}"
SANDBOX="${2:?sandbox dir required}"

if [ "$CMD" = "down" ]; then
    docker rm -f "${3:?container name required}" >/dev/null 2>&1 || true
    rm -rf "$SANDBOX"
    exit 0
fi

NAME="agentgate-test-pg-$(date +%s)-$$-$RANDOM"
# up failing after docker run would otherwise leave the container on the dind
trap '[ $? -ne 0 ] && docker rm -f "$NAME" || true' EXIT

mkdir -p "$SANDBOX"

# trust auth, no password: sandbox shape only — prod credentials arrive with
# the production wiring.
RUN_OK=0
for PORT in $(seq 18400 18404); do
    # a failed attempt leaves the container behind — clear it before retrying
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    if docker run -d --name "$NAME" -p "$PORT:5432" \
        -e POSTGRES_USER=agentgate -e POSTGRES_DB=agentgate \
        -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16 >/dev/null; then
        RUN_OK=1
        break
    fi
done
[ "$RUN_OK" = 1 ] || { echo "docker run failed on ports 18400-18404" >&2; exit 1; }

READY=0
for _ in $(seq 1 30); do
    if docker exec "$NAME" pg_isready -h 127.0.0.1 -p 5432 -U agentgate -d agentgate >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done
[ "$READY" = 1 ] || { echo "postgres never became ready" >&2; exit 1; }

echo "NAME=$NAME"
echo "PORT=$PORT"
