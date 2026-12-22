#!/bin/bash
# Throwaway sshd sandbox on the dind test daemon: alpine + openssh-server,
# user `agent`, published port reachable as dind:<port>. `up` prints
# NAME=/PORT=/HOSTKEY= KEY=VALUE for the integration test; `down` removes
# container and dir — nothing survives.
set -euo pipefail

# dind daemon, not host docker — published ports are reachable as dind:<port>
export DOCKER_HOST="${AGENTGATE_TEST_DOCKER_HOST:-tcp://dind:2375}"

CMD="${1:?usage: ssh_sandbox.sh up|down <sandbox-dir> [container] [public-key]}"
SANDBOX="${2:?sandbox dir required}"

if [ "$CMD" = "down" ]; then
    docker rm -f "${3:?container name required}" >/dev/null 2>&1 || true
    rm -rf "$SANDBOX"
    exit 0
fi

PUBKEY="${3:?public key to trust required}"

NAME="agentgate-test-ssh-$(date +%s)-$$-$RANDOM"
# up failing after docker run would otherwise leave the container on the dind
trap '[ $? -ne 0 ] && docker rm -f "$NAME" || true' EXIT

mkdir -p "$SANDBOX"

# The trusted key lands in agent's authorized_keys: a raw key is accepted
# directly, and via TrustedUserCAKeys (set before sshd starts, so it is in
# the config from the first connection) the same file makes certs signed by
# that key valid for user `agent`.
RUN_OK=0
for PORT in $(seq 18500 18504); do
    # a failed attempt leaves the container behind — clear it before retrying
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    # passwd -u: busybox adduser -D leaves the account locked ('!'), and
    # OpenSSH refuses every auth method — pubkey and cert included — for a
    # locked account. Empty field + PermitEmptyPasswords no keeps the gate.
    if docker run -d --name "$NAME" -p "$PORT:22" alpine:3 sh -c \
        'apk add --no-cache openssh-server && ssh-keygen -A && adduser -D agent && passwd -u agent && echo "TrustedUserCAKeys /home/agent/.ssh/authorized_keys" >> /etc/ssh/sshd_config && exec /usr/sbin/sshd -D'; then
        RUN_OK=1
        break
    fi
done
[ "$RUN_OK" = 1 ] || { echo "docker run failed on ports 18500-18504" >&2; exit 1; }

# apk add runs before sshd — readiness is the only slow step worth polling.
# pgrep without -x: sshd runs as PID 1 and rewrites its process title, so
# an exact-name match never hits (verified against the dind daemon).
READY=0
for _ in $(seq 1 60); do
    if docker exec "$NAME" pgrep sshd >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done
[ "$READY" = 1 ] || { echo "sshd never became ready" >&2; exit 1; }

docker exec "$NAME" sh -c \
    "mkdir -p /home/agent/.ssh && echo '$PUBKEY' >> /home/agent/.ssh/authorized_keys && chmod 700 /home/agent/.ssh && chmod 644 /home/agent/.ssh/authorized_keys && chown -R agent:agent /home/agent/.ssh"

echo "NAME=$NAME"
echo "PORT=$PORT"
docker exec "$NAME" cat /etc/ssh/ssh_host_ed25519_key.pub | sed 's/^/HOSTKEY=/'
