#!/usr/bin/env bash
# Self-check for agentgate-watchdog.sh — docker/systemctl/curl stubbed on PATH.
set -euo pipefail

WD="$(cd "$(dirname "$0")" && pwd)/agentgate-watchdog.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
stub="$tmp/bin"
mkdir -p "$stub"

cat > "$stub/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >> "$STUB_LOG"
case "$*" in
  *" ps -q gateway") echo cid123 ;;
  *"inspect -f {{.State.Running}}"*) echo "${GW_RUNNING:-false}" ;;
  *"inspect -f {{.RestartCount}}"*) echo "${GW_RESTARTS:-0}" ;;
  *" up -d"*) exit "${REMEDIATE_EXIT:-0}" ;;
esac
EOF
cat > "$stub/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >> "$STUB_LOG"
case "$*" in
  *"NRestarts"*) echo "${SIGNER_RESTARTS:-0}" ;;
  *"is-active"*) echo "${SIGNER_ACTIVE:-active}"; [ "${SIGNER_ACTIVE:-active}" = active ] ;;
  *" restart"*) exit "${REMEDIATE_EXIT:-0}" ;;
esac
EOF
cat > "$stub/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >> "$STUB_LOG"
case "$*" in
  *notif*) exit "${NTFY_EXIT:-0}" ;;
esac
[ "${HEALTH_OK:-0}" = 1 ]
EOF
chmod +x "$stub/docker" "$stub/systemctl" "$stub/curl"
touch "$tmp/ntfy.netrc" "$tmp/watchdog.env"

export PATH="$stub:$PATH" STUB_LOG="$tmp/log" NTFY_NETRC="$tmp/ntfy.netrc" \
  WATCHDOG_ENV_FILE="$tmp/watchdog.env" \
  DEPLOY_DIR="$tmp" COMPOSE_FILE="$tmp/docker-compose.yaml" STATE_FILE="$tmp/state" \
  NTFY_URL="https://notif.armanoide.net" NTFY_TOPIC=agentgate BACKOFF_SECS=300

pass=0 fail=0
check() {
  local name=$1; shift
  if "$@"; then echo "PASS: $name"; pass=$((pass + 1)); else echo "FAIL: $name"; fail=$((fail + 1)); fi
}
run() { : > "$STUB_LOG"; "$WD"; }
notified() { grep -q 'curl .*notif' "$STUB_LOG"; }
remediated() { grep -qE 'docker .*up -d|systemctl .*restart ' "$STUB_LOG"; }
not_notified() { ! notified; }
not_remediated() { ! remediated; }
alert_has() { grep -qF -- "$1" "$STUB_LOG"; }

# 1. healthy baseline, no state file → no alert, no remediation
rm -f "$STATE_FILE"
HEALTH_OK=1 GW_RUNNING=true SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "healthy baseline sends no alert" not_notified
check "healthy baseline remediates nothing" not_remediated
check "healthy baseline writes state" test -s "$STATE_FILE"

# 2. restart-count increase → alert without remediation
HEALTH_OK=1 GW_RUNNING=true SIGNER_ACTIVE=active GW_RESTARTS=2 SIGNER_RESTARTS=0 run
check "restart increase alerts" notified
check "restart increase names the restart" alert_has "restart since last check"
check "restart increase remediates nothing" not_remediated

# 3. unhealthy → remediation and alert
rm -f "$STATE_FILE"
HEALTH_OK=0 GW_RUNNING=false SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "unhealthy alerts" notified
check "unhealthy remediates gateway" remediated
check "unhealthy reports restarted gateway" alert_has "restarted: gateway "

# 4. backoff suppresses repeat while state is unchanged
HEALTH_OK=0 GW_RUNNING=false SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "backoff suppresses repeat alert" not_notified
check "backoff suppresses repeat remediation" not_remediated

# 5. failed remediation is reported as failed, not restarted
rm -f "$STATE_FILE"
HEALTH_OK=0 GW_RUNNING=false SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 REMEDIATE_EXIT=1 run
check "failed remediation alerts" notified
check "failed remediation reports failure" alert_has "restart failed: gateway "
check "failed remediation does not claim restarted" bash -c '! grep -qF "restarted:" "$STUB_LOG"'

# 6. malformed state falls back to zero without crashing
printf 'garbage\n' > "$STATE_FILE"
HEALTH_OK=1 GW_RUNNING=true SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "malformed state does not alert" not_notified
check "malformed state rewrites clean state" grep -qE '^[0-9]+\|[0-9]+\|[0-9]+\|' "$STATE_FILE"

# 7. signer-only failure remediates the signer unit
rm -f "$STATE_FILE"
HEALTH_OK=1 GW_RUNNING=true SIGNER_ACTIVE=failed GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "signer unhealthy alerts" notified
check "signer unhealthy restarts signer unit" bash -c 'grep -qE "systemctl .*restart agentgate-signer" "$STUB_LOG"'
check "signer unhealthy reports restarted signer" alert_has "restarted: signer "

# 8. healthy run clears backoff so a relapse inside BACKOFF_SECS alerts again
rm -f "$STATE_FILE"
HEALTH_OK=0 GW_RUNNING=false SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "relapse: first unhealthy alerts" notified
HEALTH_OK=1 GW_RUNNING=true SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "relapse: healthy run sends no alert" not_notified
check "relapse: healthy run clears backoff state" grep -qE '^0\|0\|0\|$' "$STATE_FILE"
HEALTH_OK=0 GW_RUNNING=false SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "relapse: unhealthy after recovery alerts" notified
check "relapse: unhealthy after recovery remediates" remediated

# 9. missing ntfy netrc fails loudly instead of silently returning 0
printf '0|0|0|\n' > "$STATE_FILE"
: > "$STUB_LOG"
if HEALTH_OK=1 GW_RUNNING=true SIGNER_ACTIVE=active GW_RESTARTS=2 SIGNER_RESTARTS=0 \
   NTFY_NETRC="$tmp/missing.netrc" "$WD" 2>"$tmp/netrc.err"; then rc=0; else rc=$?; fi
check "missing netrc exits non-zero" test "$rc" -ne 0
check "missing netrc reports on stderr" grep -qF "ntfy netrc unreadable" "$tmp/netrc.err"
check "missing netrc sends no alert" not_notified
check "missing netrc leaves state for retry" grep -qFx '0|0|0|' "$STATE_FILE"

# 10. ntfy send failure exits non-zero and leaves state untouched for retry
printf '0|0|0|\n' > "$STATE_FILE"
: > "$STUB_LOG"
if HEALTH_OK=1 GW_RUNNING=true SIGNER_ACTIVE=active GW_RESTARTS=2 SIGNER_RESTARTS=0 \
   NTFY_EXIT=1 "$WD" 2>"$tmp/send.err"; then rc=0; else rc=$?; fi
check "ntfy send failure exits non-zero" test "$rc" -ne 0
check "ntfy send failure reports on stderr" grep -qF "ntfy send failed" "$tmp/send.err"
check "ntfy send failure leaves state for retry" grep -qFx '0|0|0|' "$STATE_FILE"

# 11. alert failure on unhealthy run preserves backoff and retries alert
rm -f "$STATE_FILE"
if HEALTH_OK=0 GW_RUNNING=false SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 \
   NTFY_EXIT=1 "$WD" 2>"$tmp/unhealthy.err"; then rc=0; else rc=$?; fi
check "unhealthy alert failure exits non-zero" test "$rc" -ne 0
check "unhealthy alert failure preserves backoff state" grep -qE '^0\|0\|[1-9][0-9]*\|' "$STATE_FILE"
: > "$STUB_LOG"
HEALTH_OK=0 GW_RUNNING=false SIGNER_ACTIVE=active GW_RESTARTS=0 SIGNER_RESTARTS=0 run
check "unhealthy alert failure backs off next run" not_remediated

echo "watchdog self-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
