#!/bin/bash
# Throwaway Redis sandbox on the dind test daemon, mirroring prod's deployment
# shape (valkey 7 container beside the gateway). `up` prints NAME=/PORT=
# KEY=VALUE for the integration test; `down` removes container and dir —
# nothing survives.
set -euo pipefail

# dind daemon, not host docker — published ports are reachable as dind:<port>
export DOCKER_HOST="${AGENTGATE_TEST_DOCKER_HOST:-tcp://dind:2375}"

CMD="${1:?usage: redis_sandbox.sh up|down <sandbox-dir> [container]}"
SANDBOX="${2:?sandbox dir required}"

if [ "$CMD" = "down" ]; then
    docker rm -f "${3:?container name required}" >/dev/null 2>&1 || true
    rm -rf "$SANDBOX"
    exit 0
fi

NAME="agentgate-test-redis-$(date +%s)-$$"
# up failing after docker run would otherwise leave the container on the dind
trap '[ $? -ne 0 ] && docker rm -f "$NAME" || true' EXIT

mkdir -p "$SANDBOX"

# protected-mode off: clients arrive from the test container (non-loopback
# source inside the dind) and would be refused — safe on a throwaway sandbox.
RUN_OK=0
for PORT in $(seq 18300 18304); do
    if docker run -d --name "$NAME" -p "$PORT:6379" valkey/valkey:7 --protected-mode no >/dev/null; then
        RUN_OK=1
        break
    fi
done
[ "$RUN_OK" = 1 ] || { echo "docker run failed on ports 18300-18304" >&2; exit 1; }

READY=0
for _ in $(seq 1 30); do
    if [ "$(docker exec "$NAME" redis-cli ping 2>/dev/null || true)" = "PONG" ]; then
        READY=1
        break
    fi
    sleep 1
done
[ "$READY" = 1 ] || { echo "redis never became ready" >&2; exit 1; }

echo "NAME=$NAME"
echo "PORT=$PORT"
