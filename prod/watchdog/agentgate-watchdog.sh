#!/usr/bin/env bash
# AgentGate watchdog — checks gateway health, gateway container and signer unit;
# alerts over ntfy when unhealthy OR when either restarted since the last check;
# restarts what is down. Install at /usr/local/bin/agentgate-watchdog.sh (0755).
set -euo pipefail

# Optional overrides: KEY=value lines in /etc/agentgate/watchdog.env.
# shellcheck source=/dev/null
[ -r /etc/agentgate/watchdog.env ] && . /etc/agentgate/watchdog.env

: "${DEPLOY_DIR:=/home/norbert/docker/agentgate/prod}"
: "${COMPOSE_FILE:=$DEPLOY_DIR/docker-compose.yaml}"
: "${STATE_FILE:=/var/lib/agentgate-watchdog/state}"
: "${NTFY_URL:=https://notif.armanoide.net}"
: "${NTFY_TOPIC:=agentgate}"
: "${NTFY_USER:=agentgate}"
: "${NTFY_PASSWORD_FILE:=$DEPLOY_DIR/config/ntfy.pass}"

gateway_cid() { docker compose -f "$COMPOSE_FILE" ps -q gateway 2>/dev/null | head -n1 || true; }
gateway_health() {
  curl -kfsS https://127.0.0.1:3022/healthz >/dev/null 2>&1 \
    || curl -f http://127.0.0.1:3022/healthz >/dev/null 2>&1
}

notify() {
  local pass
  if [ ! -r "$NTFY_PASSWORD_FILE" ]; then
    echo "watchdog: ntfy password file unreadable: $NTFY_PASSWORD_FILE" >&2
    return 0
  fi
  pass=$(<"$NTFY_PASSWORD_FILE")
  curl -fsS -u "$NTFY_USER:$pass" -H "Title: agentgate-watchdog" \
    -d "$1" "$NTFY_URL/$NTFY_TOPIC" >/dev/null || echo "watchdog: ntfy send failed" >&2
}

read_counts() {
  gw_restarts=0 signer_restarts=0 gw_running=false
  local cid
  cid=$(gateway_cid)
  if [ -n "$cid" ]; then
    gw_running=$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null || echo false)
    gw_restarts=$(docker inspect -f '{{.RestartCount}}' "$cid" 2>/dev/null || echo 0)
  fi
  signer_restarts=$(systemctl show -p NRestarts --value agentgate-signer 2>/dev/null || echo 0)
}

mkdir -p "$(dirname "$STATE_FILE")"
read_counts
if [ -r "$STATE_FILE" ]; then
  read -r prev_gw prev_signer < "$STATE_FILE" || true
else
  prev_gw=$gw_restarts prev_signer=$signer_restarts
fi

signer_active=$(systemctl is-active agentgate-signer 2>/dev/null || true)
gateway_ok=false
if gateway_health; then gateway_ok=true; fi

problems=()
[ "$gateway_ok" = true ] || problems+=("gateway /healthz failed")
[ "$gw_running" = true ] || problems+=("gateway container not running")
[ "$signer_active" = active ] || problems+=("signer unit not active")

alerts=()
if [ "$gw_restarts" -gt "$prev_gw" ] || [ "$signer_restarts" -gt "$prev_signer" ]; then
  alerts+=("restart since last check (gateway $prev_gw->$gw_restarts, signer $prev_signer->$signer_restarts)")
fi

if [ "${#problems[@]}" -gt 0 ]; then
  alerts+=("UNHEALTHY: ${problems[*]}")
  restarted=""
  if [ "$gateway_ok" != true ] || [ "$gw_running" != true ]; then
    docker compose -f "$COMPOSE_FILE" up -d --force-recreate gateway >/dev/null 2>&1 || true
    restarted+="gateway "
  fi
  if [ "$signer_active" != active ]; then
    systemctl restart agentgate-signer || true
    restarted+="signer "
  fi
  if [ -n "$restarted" ]; then alerts+=("restarted: $restarted"); fi
  read_counts
fi

if [ "${#alerts[@]}" -gt 0 ]; then
  notify "$(hostname) ${alerts[*]}"
fi

printf '%s %s\n' "$gw_restarts" "$signer_restarts" > "$STATE_FILE"
