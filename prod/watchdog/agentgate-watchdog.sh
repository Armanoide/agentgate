#!/usr/bin/env bash
# AgentGate watchdog — checks gateway health, gateway container and signer unit;
# alerts over ntfy when unhealthy OR when either restarted since the last check;
# restarts what is down. Install at /usr/local/bin/agentgate-watchdog.sh (0755).
set -euo pipefail

# Optional overrides: KEY=value lines in /etc/agentgate/watchdog.env.
: "${WATCHDOG_ENV_FILE:=/etc/agentgate/watchdog.env}"
# shellcheck source=/dev/null
[ -r "$WATCHDOG_ENV_FILE" ] && . "$WATCHDOG_ENV_FILE"

: "${DEPLOY_DIR:=/home/norbert/docker/agentgate/prod}"
: "${COMPOSE_FILE:=$DEPLOY_DIR/docker-compose.yaml}"
: "${STATE_FILE:=/var/lib/agentgate-watchdog/state}"
: "${NTFY_URL:=https://notif.armanoide.net}"
: "${NTFY_TOPIC:=agentgate}"
: "${NTFY_NETRC:=/etc/agentgate/ntfy.netrc}"
: "${BACKOFF_SECS:=300}"

gateway_cid() { docker compose -f "$COMPOSE_FILE" ps -q gateway 2>/dev/null | head -n1 || true; }
gateway_health() {
  curl -kfsS --max-time 10 https://10.0.10.6:3022/healthz >/dev/null 2>&1 \
    || curl -fsS --max-time 10 http://10.0.10.6:3022/healthz >/dev/null 2>&1
}

notify() {
  if [ ! -r "$NTFY_NETRC" ]; then
    echo "watchdog: ntfy netrc unreadable: $NTFY_NETRC" >&2
    return 1
  fi
  curl -fsS --max-time 15 --netrc-file "$NTFY_NETRC" -H "Title: agentgate-watchdog" \
    -d "$1" "$NTFY_URL/$NTFY_TOPIC" >/dev/null \
    || { echo "watchdog: ntfy send failed" >&2; return 1; }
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
prev_gw=$gw_restarts prev_signer=$signer_restarts last_attempt=0 last_sig=""
if [ -e "$STATE_FILE" ]; then
  IFS='|' read -r prev_gw prev_signer last_attempt last_sig < "$STATE_FILE" || true
fi
is_uint() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
is_uint "$prev_gw" || prev_gw=0
is_uint "$prev_signer" || prev_signer=0
is_uint "$last_attempt" || last_attempt=0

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

sig="$gateway_ok $gw_running $signer_active $gw_restarts $signer_restarts"
now=$(date +%s)
if [ "${#problems[@]}" -gt 0 ]; then
  if [ "$last_attempt" -gt 0 ] && [ "$sig" = "$last_sig" ] \
     && [ $((now - last_attempt)) -lt "$BACKOFF_SECS" ]; then
    : # backoff: same unhealthy state since the last attempt, stay quiet
  else
    alerts+=("UNHEALTHY: ${problems[*]}")
    restarted="" failed=""
    if [ "$gateway_ok" != true ] || [ "$gw_running" != true ]; then
      if docker compose -f "$COMPOSE_FILE" up -d --force-recreate gateway >/dev/null 2>&1; then
        restarted+="gateway "
      else
        failed+="gateway "
      fi
    fi
    if [ "$signer_active" != active ]; then
      if systemctl restart agentgate-signer; then
        restarted+="signer "
      else
        failed+="signer "
      fi
    fi
    if [ -n "$restarted" ]; then alerts+=("restarted: $restarted"); fi
    if [ -n "$failed" ]; then alerts+=("restart failed: $failed"); fi
    read_counts
    gateway_ok=false
    if gateway_health; then gateway_ok=true; fi
    signer_active=$(systemctl is-active agentgate-signer 2>/dev/null || true)
    last_attempt=$now
    last_sig="$gateway_ok $gw_running $signer_active $gw_restarts $signer_restarts"
  fi
else
  last_attempt=0
  last_sig=""
fi

alert_failed=0
if [ "${#alerts[@]}" -gt 0 ]; then
  notify "$(hostname) ${alerts[*]}" || alert_failed=1
fi

if [ "$alert_failed" -eq 0 ]; then
  printf '%s|%s|%s|%s\n' "$gw_restarts" "$signer_restarts" "$last_attempt" "$last_sig" > "$STATE_FILE"
else
  # keep previous restart counts so pending alerts retry, but save unhealthy backoff
  printf '%s|%s|%s|%s\n' "$prev_gw" "$prev_signer" "$last_attempt" "$last_sig" > "$STATE_FILE"
  exit 1
fi
