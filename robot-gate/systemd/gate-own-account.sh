#!/usr/bin/env bash
# gate-own-account.sh: give the gate its own Linux account, so that programs in your account
# (AI agents included) can ask it for a move but cannot go around it.
#
#   sudo bash gate-own-account.sh setup --cell ~/my-cell     move the gate to its own account
#        bash gate-own-account.sh check                      try the ways around it (no sudo, changes nothing)
#   sudo bash gate-own-account.sh undo                       put everything back
#
# Options for setup: --port N (default 8785), --serial /dev/... (default: the one serial adapter),
# --no-serial (a cell without a servo port), --package SPEC (default: the newest robot-gate[robot]), --yes.
#
# After setup, the account "robot-gate" owns the cell folder (/var/lib/robot-gate/cell), the signing key,
# the running gate and the servo port. You use the gate with:   robot-gate-cell <command>
# which asks for your password (sudo) and runs that command as the gate's account.
#
# It needs systemd and sudo. It moves nothing on the robot. Turn the motors off at the power switch first.
# Software boundary only (0 PL/SIL). It never replaces the hardwired ISO 13850 emergency stop.
set -Eeuo pipefail

ACCOUNT=robot-gate
HOME_DIR=/var/lib/robot-gate
CELL=/var/lib/robot-gate/cell
KEEP=/var/lib/robot-gate-setup            # root only: what setup changed, and the cell as it was
STATE=/var/lib/robot-gate-setup/state
RULE=/etc/udev/rules.d/99-robot-gate-port.rules
WRAPPER=/usr/local/bin/robot-gate-cell
MOVED=GATE-HAS-ITS-OWN-ACCOUNT.txt

say() { printf '%s\n' "$*"; }
die() { printf '[!!] %s\n' "$*" >&2; exit 2; }
need_root() { [ "$(id -u)" = 0 ] || die "Run this with sudo."; }

# --- running things as an account, with that account's own service manager -----------------------
as() {  # as <account> <command...>
	local who=$1 uid home; shift
	uid=$(id -u "$who"); home=$(getent passwd "$who" | cut -d: -f6)
	runuser -u "$who" -- env -i HOME="$home" USER="$who" LOGNAME="$who" LANG=C.UTF-8 \
		PATH="$home/.local/bin:/usr/local/bin:/usr/bin:/bin" XDG_RUNTIME_DIR="/run/user/$uid" \
		DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" "$@"
}
gate_json() { curl -fsS -m 5 "http://127.0.0.1:$1/v1/$2" 2>/dev/null; }
field() { python3 -I -c 'import json,sys
try: v=json.load(sys.stdin)
except ValueError: v={}
for k in sys.argv[1].split("."): v=v.get(k) if isinstance(v,dict) else None
print("" if v is None else str(v).lower() if isinstance(v,bool) else v)' "$1"; }
port_owner() {  # the uid that listens on 127.0.0.1:<port>
	local hex; hex=$(printf '%04X' "$1")
	awk -v p=":$hex" '$4=="0A" && substr($2,length($2)-4)==p {print $8; exit}' /proc/net/tcp
}
wait_for_gate() { local i; for i in $(seq 60); do gate_json "$1" health >/dev/null && return 0; sleep 0.5; done; return 1; }
refuse_if_it_can_move() {
	local r; r=$(gate_json "$1" ready) || return 0
	[ "$(field mode <<<"$r")" != armed ] || die "The motors are armed. Disarm first. Nothing was changed."
	[ "$(field hold_latched <<<"$r")" != true ] || die "HOLD is on, and this restarts the gate. A person at the robot releases it first. Nothing was changed."
	[ "$(field full_auto <<<"$r")" != true ] || die "Full auto is on. End it first. Nothing was changed."
}
confirm() {
	[ "${YES:-}" = 1 ] && return 0
	[ -t 0 ] || die "This needs a person at a terminal."
	local a; read -r -p "$1 Type yes to go on: " a; [ "$a" = yes ] || die "Nothing was changed."
}
load_state() { [ -r "$STATE" ] || die "Setup was not run on this computer ($STATE is missing)."; . "$STATE"; }
remove_port_rule() {
	[ -e "$RULE" ] || return 0
	rm -f /etc/udev/rules.d/99-robot-gate-port.rules
	udevadm control --reload || true
	[ -z "${SERIAL_DEV:-}" ] || udevadm trigger --action=change "$SERIAL_DEV" || true
	udevadm settle || true
}
remove_account() {  # its home folder stays; the caller moves that aside
	local uid i; uid=$(id -u "$ACCOUNT" 2>/dev/null) || return 0
	loginctl disable-linger "$ACCOUNT" 2>/dev/null || true
	systemctl stop "user@$uid.service" 2>/dev/null || true
	pkill -KILL -u "$uid" 2>/dev/null || true
	for i in $(seq 20); do pgrep -u "$uid" >/dev/null || break; sleep 0.25; done
	userdel "$ACCOUNT"
}
set_aside() {  # move a file or folder into a root-only folder, never delete it
	[ -e "$1" ] || return 0
	mkdir -p "$2"; mv -T "$1" "$2/$(basename "$1").$(date +%s%N)"
}

# --- setup ---------------------------------------------------------------------------------------
rollback() {
	[ "$BASHPID" = "$$" ] || exit 1   # a failing $(...) only fails; the script itself puts things back
	trap - ERR INT TERM; set +e
	local aside; aside="$KEEP-failed-$(date +%Y%m%d-%H%M%S)"
	say "[!!] Setup did not finish (line ${1:-?}). Putting everything back..."
	id "$ACCOUNT" >/dev/null 2>&1 && as "$ACCOUNT" systemctl --user stop robot-gate-phone.service robot-gate.service 2>/dev/null
	remove_account
	rm -f /usr/local/bin/robot-gate-cell; remove_port_rule
	if [ -d "$KEEP/before/.robot-gate" ]; then
		set_aside "$OLD_CELL/.robot-gate" "$KEEP/aside"; mv -T "$KEEP/before/.robot-gate" "$OLD_CELL/.robot-gate"
	fi
	set_aside "$OLD_CELL/$MOVED" "$KEEP/aside"; set_aside "$HOME_DIR" "$KEEP/aside"
	mv -T "$KEEP" "$aside"
	[ -z "$OLD_UNIT" ] || as "$OWNER" systemctl --user enable --now "$OLD_UNIT"
	[ "$OLD_PHONE" != 1 ] || as "$OWNER" systemctl --user enable --now robot-gate-phone.service
	if [ -z "$OLD_UNIT" ] || wait_for_gate "$PORT"; then say "The gate is back as it was. What setup had made is in $aside (root only)."
	else say "[!!] The old gate does not answer. Start it: systemctl --user start $OLD_UNIT"; fi
	exit 1
}

setup() {
	need_root
	OLD_CELL='' PORT=8785 SERIAL_DEV='' NO_SERIAL='' PACKAGE='robot-gate[robot]' YES=''
	while [ $# -gt 0 ]; do case $1 in
		--cell) OLD_CELL=${2:?}; shift 2;; --port) PORT=${2:?}; shift 2;; --serial) SERIAL_DEV=${2:?}; shift 2;;
		--no-serial) NO_SERIAL=1; shift;; --package) PACKAGE=${2:?}; shift 2;; --yes) YES=1; shift;;
		*) die "Unknown option: $1";; esac; done
	OWNER=${SUDO_USER:-}; [ -n "$OWNER" ] && [ "$OWNER" != root ] || die "Run this with sudo from the account that runs the gate now."
	[[ $PORT =~ ^[0-9]+$ ]] || die "--port needs a number."
	[ ! -e "$KEEP" ] && [ ! -e "$HOME_DIR" ] || die "Setup was already run here. See: check, undo."
	[ -n "$OLD_CELL" ] || die "Say which cell: --cell FOLDER"
	OLD_CELL=$(realpath -e "$OLD_CELL") || die "That cell folder does not exist."
	[ -f "$OLD_CELL/gate.yaml" ] && [ -f "$OLD_CELL/ROBOT.md" ] || die "$OLD_CELL has no gate.yaml and ROBOT.md."
	[ -d "$OLD_CELL/.robot-gate" ] && [ ! -L "$OLD_CELL/.robot-gate" ] || die "$OLD_CELL has no .robot-gate folder."
	! id "$ACCOUNT" >/dev/null 2>&1 || die "An account named $ACCOUNT is already there."
	local t; for t in systemctl loginctl runuser udevadm curl python3 fuser pkill sudo; do command -v "$t" >/dev/null || die "This computer has no $t."; done
	local uv; uv=$(as "$OWNER" sh -c 'command -v uv') || die "uv is not installed for $OWNER."

	# Every file gate.yaml names must be inside the cell, or the new account could not reach it.
	local names; names=$(python3 -I - "$OLD_CELL" <<'PY'
import os, re, sys
cell = os.path.realpath(sys.argv[1]); out = []
for line in open(os.path.join(cell, "gate.yaml"), encoding="utf-8"):
    m = re.match(r"^([a-z_]+_path):\s*(.+?)\s*(?:#.*)?$", line)
    if not m or m[2] in ("null", "~", "''", '""'): continue
    p = os.path.realpath(os.path.join(cell, os.path.expanduser(m[2].strip("'\""))))
    if not p.startswith(cell + os.sep): sys.exit(f"[!!] gate.yaml's {m[1]} is outside the cell folder: {p}")
    if m[1] == "private_key_path" and not p.startswith(os.path.join(cell, ".robot-gate") + os.sep):
        sys.exit(f"[!!] The signing key is not in .robot-gate: {p}. Move it there first.")
    out.append(os.path.relpath(p, cell).split(os.sep)[0])
print("\n".join(sorted(set(out) | {"ROBOT.md", "gate.yaml", "envelope.json", "skills", "policies", "changes", "evidence", "weights", "rrf"})))
PY
	) || die "Nothing was changed."

	refuse_if_it_can_move "$PORT"
	OLD_UNIT=''; OLD_PHONE=0
	local pid; pid=$(fuser "$PORT/tcp" 2>/dev/null | tr -s ' ' '\n' | grep -m1 . || true)
	[ -n "$pid" ] || [ -z "$(port_owner "$PORT")" ] || die "Something holds port $PORT, but this cannot see which program. Nothing was changed."
	if [ -n "$pid" ]; then
		[ "$(stat -c %U "/proc/$pid")" = "$OWNER" ] || die "Port $PORT is held by another account."
		[ "$(gate_json "$PORT" health | field workspace)" = "$OLD_CELL" ] || die "The gate on port $PORT does not serve $OLD_CELL."
		OLD_UNIT=$(sed -n 's#.*/\([^/]*\.service\)$#\1#p' "/proc/$pid/cgroup" | tail -1)
		[ -n "$OLD_UNIT" ] && [[ $OLD_UNIT != user@* ]] || die "The gate was started by hand. Stop it, then run this again."
	fi
	if as "$OWNER" systemctl --user is-active --quiet robot-gate-phone.service; then OLD_PHONE=1; fi

	SERIAL_ID=''
	if [ -z "$NO_SERIAL" ]; then
		if [ -z "$SERIAL_DEV" ]; then
			local found=(); for t in /dev/serial/by-id/*; do if [ -e "$t" ]; then found+=("$t"); fi; done
			[ ${#found[@]} = 1 ] || die "Found ${#found[@]} serial adapters. Say which one is the robot: --serial /dev/serial/by-id/..."
			SERIAL_DEV=${found[0]}
		fi
		SERIAL_DEV=$(realpath -e "$SERIAL_DEV") || die "That serial port does not exist."
		SERIAL_ID=$(udevadm info -q property -n "$SERIAL_DEV" | sed -n 's/^ID_SERIAL=//p')
		[[ $SERIAL_ID =~ ^[A-Za-z0-9_.:+-]+$ ]] || die "$SERIAL_DEV has no serial number to know it by."
	fi

	say "This gives the gate its own account on this computer:"
	say "  Cell      : $OLD_CELL  ->  $CELL"
	say "  Gate      : port $PORT, ${OLD_UNIT:-not running}  ->  the account $ACCOUNT, installed from $PACKAGE"
	say "  Servo port: ${SERIAL_DEV:-none}${SERIAL_ID:+ ($SERIAL_ID): only $ACCOUNT can open it. Other USB devices stay as they are}"
	say "  Phones    : paired phones stay paired. The phone link is $([ $OLD_PHONE = 1 ] && echo 'on and stays on' || echo 'off and stays off')."
	say "  You       : use the gate with robot-gate-cell <command>. It asks for your password."
	say "Turn the motors off at the power switch first. Nothing on the robot is moved by this."
	confirm "Undo it later with: sudo bash $0 undo."

	umask 077
	local need free; need=$(du -sk "$OLD_CELL/.robot-gate" | cut -f1); free=$(df -Pk /var/lib | awk 'NR==2 {print $4}')
	[ "$free" -gt $((need + 1500000)) ] || die "Not enough free disk space on /var/lib. Nothing was changed."
	KEYS_ADDED=1; if grep -qx keys <<<"$names"; then KEYS_ADDED=0; fi
	mkdir -p "$KEEP/before"
	local v; for v in KEYS_ADDED OWNER OLD_CELL OLD_UNIT OLD_PHONE PORT SERIAL_DEV SERIAL_ID; do printf '%s=%q\n' "$v" "${!v}"; done >"$STATE"
	trap 'rollback $LINENO' ERR INT TERM

	say "1/6 The account"
	useradd --system --user-group --no-create-home --home-dir "$HOME_DIR" --shell /usr/sbin/nologin --comment "robot-gate" "$ACCOUNT"
	if getent group video >/dev/null; then usermod -aG video "$ACCOUNT"; fi   # the cell's cameras
	install -d -m 0711 -o "$ACCOUNT" -g "$ACCOUNT" "$HOME_DIR"
	loginctl enable-linger "$ACCOUNT"
	local uid i; uid=$(id -u "$ACCOUNT"); systemctl start "user@$uid.service"
	for i in $(seq 40); do if [ -S "/run/user/$uid/bus" ]; then break; fi; sleep 0.25; done; [ -S "/run/user/$uid/bus" ]

	say "2/6 robot-gate for that account"
	cd "$HOME_DIR"
	install -d -m 0755 -o "$ACCOUNT" -g "$ACCOUNT" "$HOME_DIR/.local" "$HOME_DIR/.local/bin"
	install -m 0755 -o "$ACCOUNT" -g "$ACCOUNT" "$uv" "$HOME_DIR/.local/bin/uv"
	local spec=$PACKAGE base=${PACKAGE%%\[*}
	if [ -f "$base" ]; then  # a wheel on this computer
		install -m 0644 -o "$ACCOUNT" -g "$ACCOUNT" "$base" "$HOME_DIR/"; spec="$HOME_DIR/$(basename "$base")${PACKAGE#"$base"}"
	fi
	as "$ACCOUNT" uv tool install --quiet --python "$(command -v python3)" "$spec"
	as "$ACCOUNT" robot-gate --version

	say "3/6 The cell"
	[ $OLD_PHONE = 0 ] || as "$OWNER" systemctl --user disable --now robot-gate-phone.service
	[ -z "$OLD_UNIT" ] || as "$OWNER" systemctl --user disable --now "$OLD_UNIT"
	install -d -m 0755 -o "$ACCOUNT" -g "$ACCOUNT" "$CELL"
	while read -r t; do
		if [ "$t" != .robot-gate ] && [ -e "$OLD_CELL/$t" ]; then cp -a "$OLD_CELL/$t" "$CELL/"; fi
	done <<<"$names"
	mv -T "$OLD_CELL/.robot-gate" "$KEEP/before/.robot-gate"
	cp -a "$KEEP/before/.robot-gate" "$CELL/.robot-gate"
	chown -hR "$ACCOUNT:$ACCOUNT" "$CELL"; chmod -R go-w "$CELL"; chmod -R go-rwx "$CELL/.robot-gate"
	# Your programs check ROBOT.md's signature with the public key, so that one stays readable.
	local kid; kid=$(sed -n 's/.*ROBOT-MD-SIG v=[0-9]* kid=\([A-Za-z0-9._-]*\) .*/\1/p' "$CELL/ROBOT.md" | tail -1)
	if [ $KEYS_ADDED = 1 ] && [ -n "$kid" ] && [ -f "$CELL/.robot-gate/keys/robot_gate.pub.json" ]; then
		install -d -m 0755 -o "$ACCOUNT" -g "$ACCOUNT" "$CELL/keys" "$CELL/keys/rrf"
		install -m 0644 -o "$ACCOUNT" -g "$ACCOUNT" "$CELL/.robot-gate/keys/robot_gate.pub.json" "$CELL/keys/rrf/$kid.json"
	fi
	printf '%s\n' "This cell's gate has its own account since $(date +%F)." "The live files are in $CELL. The ROBOT.md and gate.yaml here are old copies." \
		"Use: robot-gate-cell status" >"$OLD_CELL/$MOVED"
	chown "$OWNER:" "$OLD_CELL/$MOVED"; chmod 0644 "$OLD_CELL/$MOVED"

	say "4/6 The servo port"
	if [ -n "$SERIAL_ID" ]; then
		printf '%s\n' "# The robot's servo port, only for the gate. Written by gate-own-account.sh." \
			"SUBSYSTEM==\"tty\", ENV{ID_SERIAL}==\"$SERIAL_ID\", GROUP=\"$ACCOUNT\", MODE=\"0660\"" >"$RULE"
		chmod 0644 "$RULE"; udevadm control --reload; udevadm trigger --action=change "$SERIAL_DEV"; udevadm settle
		[ "$(stat -c '%G %a' "$SERIAL_DEV")" = "$ACCOUNT 660" ]
		if fuser -s "$SERIAL_DEV"; then say "[!!] Another program still has the servo port open."; false; fi
	fi

	say "5/6 The command robot-gate-cell"
	cat >"$WRAPPER" <<SH
#!/bin/sh
# Runs a robot-gate command as the gate's own account. Written by gate-own-account.sh.
exec sudo -u $ACCOUNT -- /usr/bin/env -C $CELL HOME=$HOME_DIR XDG_RUNTIME_DIR=/run/user/$uid \\
	DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus PATH=$HOME_DIR/.local/bin:/usr/local/bin:/usr/bin:/bin \\
	\${CLAUDECODE:+CLAUDECODE=1} \${AI_AGENT:+AI_AGENT=1} \${GEMINI_CLI:+GEMINI_CLI=1} \${ANTIGRAVITY_CONVERSATION_ID:+ANTIGRAVITY_CONVERSATION_ID=1} \\
	$HOME_DIR/.local/bin/robot-gate "\$@"
SH
	chmod 0755 "$WRAPPER"

	say "6/6 Start"
	as "$ACCOUNT" robot-gate install-systemd --user-unit --dir "$CELL" --port "$PORT" --now
	wait_for_gate "$PORT"; [ "$(port_owner "$PORT")" = "$uid" ]
	[ $OLD_PHONE = 0 ] || as "$ACCOUNT" robot-gate phone on --dir "$CELL" --gate-port "$PORT"
	trap - ERR INT TERM
	say ""
	say "Setup is done. Now try the ways around it, from your own account, without sudo:"
	say "  bash $0 check"
	say "Then use the gate with: robot-gate-cell status"
}

# --- check ---------------------------------------------------------------------------------------
ok() { say "[ok] $1"; }
no() { say "[!!] $1"; BAD=1; }
check() {
	local port=8785 serial='' p uid g before
	BAD=0
	while [ $# -gt 0 ]; do case $1 in --port) port=${2:?}; shift 2;; --serial) serial=${2:?}; shift 2;; *) die "Unknown option: $1";; esac; done
	[ "$(id -u)" != 0 ] || die "Run check without sudo: it tries what your own account can do."
	uid=$(id -u "$ACCOUNT" 2>/dev/null) || die "The gate has no account of its own on this computer."
	say "What the account $(id -un) can do around the gate:"
	if [ "$(port_owner "$port")" = "$uid" ]; then ok "The gate on port $port runs as $ACCOUNT."; else no "The gate on port $port does not run as $ACCOUNT."; fi
	if ls "$CELL/.robot-gate" >/dev/null 2>&1; then no "The private folder $CELL/.robot-gate can be read."; else ok "The signing key, phone list and records cannot be read."; fi
	if ls "/run/user/$uid" >/dev/null 2>&1; then no "/run/user/$uid can be read."; else ok "The token that releases a HOLD cannot be read."; fi
	before=$BAD
	for p in "$HOME_DIR" "$CELL" "$CELL/ROBOT.md" "$CELL/gate.yaml" "$CELL/envelope.json" "$HOME_DIR/.local/bin" "$HOME_DIR/.local/bin/uv" \
		"$WRAPPER" "$RULE" /usr/local/bin /etc/udev/rules.d; do
		if [ -w "$p" ]; then no "$p can be changed."; fi
	done
	[ "$BAD" != "$before" ] || ok "The limits, the approver list and the gate's program cannot be changed."
	if [ -z "$serial" ]; then
		for p in /dev/ttyACM* /dev/ttyUSB*; do if [ -e "$p" ] && [ "$(stat -c %G "$p")" = "$ACCOUNT" ]; then serial=$p; fi; done
	fi
	if [ -z "$serial" ] && [ ! -e "$RULE" ]; then say "[--] Setup was run without a servo port."
	elif [ -z "$serial" ]; then no "No servo port belongs to the gate now. Is the robot's USB cable in?"
	elif [ -r "$serial" ] || [ -w "$serial" ]; then no "The servo port $serial can be opened."
	else ok "The servo port $serial cannot be opened."; fi
	if sudo -n true 2>/dev/null; then no "sudo works without a password now, so a program can become the gate's account."; else ok "sudo asks for a password."; fi
	for g in docker lxd disk "$ACCOUNT"; do if id -nG | tr ' ' '\n' | grep -qx "$g"; then no "This account is in the group $g, which gets around all of this."; fi; done
	if [ "$BAD" = 0 ]; then say "This account cannot go around the gate. A backup of the old cell folder may still hold the signing key."
	else say "Fix the lines marked [!!]."; return 1; fi
}

# --- undo ----------------------------------------------------------------------------------------
undo() {
	need_root; load_state; YES=''; [ "${1:-}" != --yes ] || YES=1
	refuse_if_it_can_move "$PORT"
	say "This puts the gate back in the account $OWNER, with the cell in $OLD_CELL, as it is now (records and paired phones included)."
	confirm "Programs in your account can then go around the gate again."
	local ver phone=0 old_ver f done_dir; ver=$(as "$ACCOUNT" robot-gate --version | awk '{print $NF}')
	trap 'say "[!!] Undo stopped (line $LINENO). Nothing was deleted: the cell is in $CELL or under $KEEP. Fix the cause and run undo again."' ERR
	cd /
	if as "$ACCOUNT" systemctl --user is-active --quiet robot-gate-phone.service; then phone=1; fi
	as "$ACCOUNT" systemctl --user stop robot-gate-phone.service 2>/dev/null || true
	as "$ACCOUNT" systemctl --user stop robot-gate.service
	while read -r f; do
		if [ "$f" = keys ] && [ "$KEYS_ADDED" = 1 ]; then continue; fi   # only the copy of the public key
		set_aside "$OLD_CELL/$f" "$KEEP/old-copies"
		cp -a "$CELL/$f" "$OLD_CELL/$f"; chown -hR "$OWNER:" "$OLD_CELL/$f"
	done < <(find "$CELL" -mindepth 1 -maxdepth 1 -printf '%f\n')
	remove_port_rule; rm -f /usr/local/bin/robot-gate-cell; set_aside "$OLD_CELL/$MOVED" "$KEEP/old-copies"
	remove_account; set_aside "$HOME_DIR" "$KEEP/account"
	done_dir="$KEEP-undone-$(date +%Y%m%d-%H%M%S)"; mv -T "$KEEP" "$done_dir"
	old_ver=$(as "$OWNER" robot-gate --version 2>/dev/null | awk '{print $NF}' || true)
	if [ "$old_ver" != "$ver" ]; then
		say "Your account has robot-gate ${old_ver:-none}; the cell was last run by $ver. Installing $ver."
		as "$OWNER" uv tool install --quiet --force "robot-gate[robot]==$ver" || say "[!!] That did not work. Run: uv tool install --force \"robot-gate[robot]==$ver\""
	fi
	if [ -n "$OLD_UNIT" ]; then
		as "$OWNER" systemctl --user enable --now "$OLD_UNIT"
		wait_for_gate "$PORT" || say "[!!] The gate does not answer. See: journalctl --user -u $OLD_UNIT -n 50"
	fi
	[ $phone = 0 ] || as "$OWNER" robot-gate phone on --dir "$OLD_CELL" --gate-port "$PORT" || say "[!!] Turn the phone link on again: robot-gate phone on"
	say "Done. The gate runs in the account $OWNER again. A copy of everything is in $done_dir (root only)."
}

case ${1:-} in
	setup) shift; setup "$@";;
	check) shift; check "$@";;
	undo) shift; undo "$@";;
	*) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2;;
esac
