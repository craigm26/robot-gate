#!/bin/sh
# Graft Robotics — Optional robot-gate sidecar launcher & hardware fault watchdog.
# Starts `robot-gate serve --host 127.0.0.1 --port 8785` when robot-gate/uvx and
# gate.yaml are available; otherwise runs a low-overhead hardware/fault watchdog.

set -u

HOST="${GRAFT_BRIDGE_HOST:-127.0.0.1}"
PORT="${GRAFT_BRIDGE_PORT:-8785}"
WORKSPACE_DIR="${GRAFT_WORKSPACE_DIR:-$HOME}"
DATA_DIR="${GRAFT_DATA_DIR:-$HOME/.robot-gate}"
POLL_INTERVAL="${GRAFT_WATCHDOG_INTERVAL:-15}"

log() {
  printf '[graft-sidecar] %s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" >&2
}

find_gate_dir() {
  if [ -f "$WORKSPACE_DIR/gate.yaml" ]; then
    printf '%s' "$WORKSPACE_DIR"
    return 0
  fi
  if [ -f "$HOME/gate.yaml" ]; then
    printf '%s' "$HOME"
    return 0
  fi
  return 1
}

# 1. If gate.yaml and robot-gate (or uvx) are available, exec the real bridge.
if GATE_DIR="$(find_gate_dir)"; then
  if command -v robot-gate >/dev/null 2>&1; then
    log "Found gate.yaml in $GATE_DIR; launching robot-gate serve on http://${HOST}:${PORT}"
    cd "$GATE_DIR" || exit 1
    exec robot-gate serve --host "$HOST" --port "$PORT"
  fi
  if command -v uvx >/dev/null 2>&1; then
    log "Found gate.yaml in $GATE_DIR; launching via uvx robot-gate serve on http://${HOST}:${PORT}"
    cd "$GATE_DIR" || exit 1
    exec uvx robot-gate serve --host "$HOST" --port "$PORT"
  fi
  log "Found gate.yaml in $GATE_DIR, but neither robot-gate nor uvx is installed; falling back to watchdog mode."
else
  log "No gate.yaml found in $WORKSPACE_DIR or $HOME; running hardware & fault watchdog mode."
fi

# 2. Low-overhead hardware & fault watchdog fallback.
RUNNING=1
on_stop() {
  RUNNING=0
  log "Received shutdown signal; stopping watchdog."
}
trap on_stop INT TERM

probe_devices() {
  FOUND=""
  for dev in /dev/ttyACM* /dev/ttyUSB* /dev/video*; do
    if [ -e "$dev" ]; then
      if [ -z "$FOUND" ]; then
        FOUND="$dev"
      else
        FOUND="$FOUND,$dev"
      fi
    fi
  done
  printf '%s' "${FOUND:-none}"
}

notify_fault() {
  FAULT_PATH="$1"
  SNIPPET="$(head -c 360 "$FAULT_PATH" 2>/dev/null | tr '\n\r' '  ')"
  MSG="[Graft Robotics Watchdog FAULT] Detected fault file at ${FAULT_PATH}: ${SNIPPET}. Invoke software_hold immediately and inspect the physical robot cell (physical ISO 13850 E-stop required; software checks are 0 PL/SIL)."
  log "$MSG"

  if command -v agentapi >/dev/null 2>&1; then
    if [ -n "${GRAFT_CONVERSATION_ID:-}" ]; then
      agentapi send-message --conversation-id "$GRAFT_CONVERSATION_ID" "$MSG" >/dev/null 2>&1 || \
        agentapi new-conversation "$MSG" >/dev/null 2>&1 || true
    else
      agentapi new-conversation "$MSG" >/dev/null 2>&1 || true
    fi
  fi
}

LAST_DEVICES=""
LAST_FAULT_SIG=""

while [ "$RUNNING" -eq 1 ]; do
  CURRENT_DEVICES="$(probe_devices)"
  if [ "$CURRENT_DEVICES" != "$LAST_DEVICES" ]; then
    log "Hardware topology update: devices=${CURRENT_DEVICES}"
    LAST_DEVICES="$CURRENT_DEVICES"
  fi

  ACTIVE_FAULT=""
  for candidate in "${GRAFT_FAULT_FILE:-}" "$WORKSPACE_DIR/.robot-gate/fault.json" "$DATA_DIR/fault.json"; do
    if [ -n "$candidate" ] && [ -s "$candidate" ]; then
      ACTIVE_FAULT="$candidate"
      break
    fi
  done

  if [ -n "$ACTIVE_FAULT" ]; then
    FAULT_SIG="$(cksum "$ACTIVE_FAULT" 2>/dev/null | awk '{print $1 ":" $2}')"
    if [ -n "$FAULT_SIG" ] && [ "$FAULT_SIG" != "$LAST_FAULT_SIG" ]; then
      LAST_FAULT_SIG="$FAULT_SIG"
      notify_fault "$ACTIVE_FAULT"
    fi
  else
    LAST_FAULT_SIG=""
  fi

  sleep "$POLL_INTERVAL" &
  SLEEP_PID=$!
  wait "$SLEEP_PID" 2>/dev/null || true
done

exit 0
