#!/usr/bin/env bash
# Tests of uninstall.sh. It removes system files, so it runs only as root in a throwaway container; systemctl
# and nyrend are stubs that log their calls. The nyrend stub honours NYREN_FAKE_RELEASE_RC (the exit code of
# `--release-all`); the systemctl stub honours NYREN_FAKE_STOP_ERR (stderr + non-zero exit for `stop`). usage:
#   docker run --rm -e NYREN_INSTALL_TEST=1 -v "$PWD:/src:ro" ubuntu:24.04 bash /src/packaging/uninstall-test.sh
set -uo pipefail
[ "${NYREN_INSTALL_TEST:-}" = 1 ] && [ "$(id -u)" = 0 ] && [ -f /.dockerenv ] || {
  echo "uninstall-test.sh: run as root in a throwaway container with NYREN_INSTALL_TEST=1 (see the usage line)" >&2
  exit 1
}
src=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
log=$work/log
stubs=$work/stubs
mkdir -p "$stubs"
# systemctl stub: logs argv; `stop` fails (with NYREN_FAKE_STOP_ERR on stderr) when that var is set.
printf '#!/bin/sh\necho "systemctl $*" >> "%s"\nif [ "$1" = stop ] && [ -n "${NYREN_FAKE_STOP_ERR:-}" ]; then echo "$NYREN_FAKE_STOP_ERR" >&2; exit 1; fi\nexit 0\n' "$log" > "$stubs/systemctl"
# nyrend stub: logs argv; `--release-all` exits NYREN_FAKE_RELEASE_RC (default 0).
printf '#!/bin/sh\necho "nyrend $*" >> "%s"\nif [ "$1" = --release-all ]; then exit "${NYREN_FAKE_RELEASE_RC:-0}"; fi\nexit 0\n' "$log" > "$stubs/nyrend"
chmod +x "$stubs/systemctl" "$stubs/nyrend"

fail=0
ok() { echo "ok - $1"; }
not_ok() { echo "not ok - $1"; fail=1; }
check() { if eval "$2"; then ok "$1"; else not_ok "$1"; fi; }

# The files a prior install left, that uninstall.sh thaws-then-removes.
setup() {
  : > "$log"
  rm -rf /etc/nyren /var/lib/nyren /run/nyren /usr/local/lib/nyren
  mkdir -p /etc/nyren /var/lib/nyren /run/nyren /etc/systemd/system /etc/default/grub.d /usr/local/bin /usr/local/lib/nyren
  cp "$stubs/nyrend" /usr/local/bin/nyrend
  # install.sh places a matching uninstall.sh here for offline teardown; uninstall removes it last.
  : > /usr/local/lib/nyren/uninstall.sh
  : > /etc/systemd/system/nyrend.service
  : > /etc/systemd/system/nyren.slice
  : > /etc/default/grub.d/99-nyren-lsm.cfg
  # The hosted installer drops a systemd override in; uninstall must remove the whole dir (D3).
  mkdir -p /etc/systemd/system/nyrend.service.d
  : > /etc/systemd/system/nyrend.service.d/licence.conf
  : > /var/lib/nyren/held.state
}

run() { NYREN_SYSTEMCTL="$stubs/systemctl" NYREN_BIN=/usr/local/bin/nyrend bash "$src/uninstall.sh" "$@"; }

# --- 1) Happy path: stop confirmed, release succeeds, everything removed. ---
setup
if run > "$work/out" 2>&1; then ok "uninstall exits 0"; else not_ok "uninstall exits 0"; fi
check "the unit is stopped BEFORE --release-all (so it cannot re-freeze a thawed hold)" 'awk "/systemctl stop nyrend/{s=NR} /nyrend --release-all/{r=NR} END{exit !(s && r && s<r)}" "$log"'
check "--release-all is invoked while the binary still exists" 'grep -q "nyrend --release-all" "$log"'
check "the unit is disabled" 'grep -q "systemctl disable nyrend" "$log"'
check "the binary, config, state and unit files are removed" '[ ! -e /usr/local/bin/nyrend ] && [ ! -e /etc/nyren ] && [ ! -e /var/lib/nyren ] && [ ! -e /etc/systemd/system/nyrend.service ] && [ ! -e /etc/systemd/system/nyren.slice ]'
check "the installer override (licence.conf) and its now-empty dir are removed (D3)" '[ ! -e /etc/systemd/system/nyrend.service.d/licence.conf ] && [ ! -e /etc/systemd/system/nyrend.service.d ]'
check "the host's offline uninstall copy and its lib dir are removed" '[ ! -e /usr/local/lib/nyren/uninstall.sh ] && [ ! -e /usr/local/lib/nyren ]'
check "the grub drop-in file itself is removed (D7), not just the note printed" '[ ! -e /etc/default/grub.d/99-nyren-lsm.cfg ]'
check "the reboot/grub note IS printed when the grub drop-in existed (D7)" 'grep -q "run update-grub and reboot" "$work/out"'

# --- 1e) Run the REAL script FROM its installed path: it unlinks itself yet still completes. ---
setup
cp "$src/uninstall.sh" /usr/local/lib/nyren/uninstall.sh
if NYREN_SYSTEMCTL="$stubs/systemctl" NYREN_BIN=/usr/local/bin/nyrend \
   bash /usr/local/lib/nyren/uninstall.sh > "$work/out" 2>&1; then ok "the installed copy runs and exits 0"; else not_ok "the installed copy runs and exits 0"; fi
check "a script run from its own installed path still reaches the final message after unlinking itself" 'grep -q "nyrend removed" "$work/out"'
check "the installed copy removed itself" '[ ! -e /usr/local/lib/nyren/uninstall.sh ]'

# --- 1b) No grub drop-in (installed without --self-protect): the reboot/grub note is suppressed (D7). ---
setup
rm -f /etc/default/grub.d/99-nyren-lsm.cfg
if run > "$work/out" 2>&1; then ok "uninstall exits 0 with no grub drop-in"; else not_ok "uninstall exits 0 with no grub drop-in"; fi
check "the grub/reboot note is NOT printed when no drop-in was present (D7)" '! grep -q "update-grub" "$work/out"'
check "it still reports nyrend removed" 'grep -q "nyrend removed" "$work/out"'
check "the override directory is still removed without a grub drop-in (D3)" '[ ! -e /etc/systemd/system/nyrend.service.d ]'

# --- 1c) An operator's own drop-in (systemctl edit) is PRESERVED; only licence.conf + empty dir go. ---
setup
: > /etc/systemd/system/nyrend.service.d/10-limits.conf
if run > "$work/out" 2>&1; then ok "uninstall exits 0 with an operator drop-in present"; else not_ok "uninstall exits 0 with an operator drop-in present"; fi
check "the installer's licence.conf is removed" '[ ! -e /etc/systemd/system/nyrend.service.d/licence.conf ]'
check "the operator's own drop-in and the dir are KEPT (not rm -rf'd)" '[ -e /etc/systemd/system/nyrend.service.d/10-limits.conf ] && [ -d /etc/systemd/system/nyrend.service.d ]'

# --- 1d) nyrend.service.d is a SYMLINK to a shared dir: uninstall must NOT delete through it. ---
setup
rm -rf /etc/systemd/system/nyrend.service.d
mkdir -p /etc/systemd/system/shared-dropins
: > /etc/systemd/system/shared-dropins/licence.conf
: > /etc/systemd/system/shared-dropins/other.conf
ln -s /etc/systemd/system/shared-dropins /etc/systemd/system/nyrend.service.d
if run > "$work/out" 2>&1; then ok "uninstall exits 0 with a symlinked override dir"; else not_ok "uninstall exits 0 with a symlinked override dir"; fi
check "a symlinked override dir is NOT followed: the shared target's files survive" '[ -e /etc/systemd/system/shared-dropins/licence.conf ] && [ -e /etc/systemd/system/shared-dropins/other.conf ]'
rm -f /etc/systemd/system/nyrend.service.d
rm -rf /etc/systemd/system/shared-dropins

# --- 2) --release-all fails: ABORT, and KEEP the binary + state + unit files (nothing removed). ---
setup
export NYREN_FAKE_RELEASE_RC=1
if run > "$work/out" 2>&1; then not_ok "a failed --release-all aborts (non-zero)"; else ok "a failed --release-all aborts (non-zero)"; fi
unset NYREN_FAKE_RELEASE_RC
check "the binary and state are KEPT when --release-all fails" '[ -x /usr/local/bin/nyrend ] && [ -e /var/lib/nyren/held.state ]'
check "the unit files are NOT removed when --release-all fails" '[ -e /etc/systemd/system/nyrend.service ] && [ -e /etc/systemd/system/nyren.slice ]'
check "the override dir, grub drop-in and host uninstall copy are KEPT on a release-fail abort (fail-closed)" '[ -e /etc/systemd/system/nyrend.service.d/licence.conf ] && [ -e /etc/default/grub.d/99-nyren-lsm.cfg ] && [ -e /usr/local/lib/nyren/uninstall.sh ]'
check "the unit is NOT disabled when --release-all fails" '! grep -q "systemctl disable nyrend" "$log"'
check "it explains the binary + state were kept" 'grep -q "KEPT" "$work/out"'

# --- 3) stop cannot confirm the daemon stopped (a real error): ABORT before releasing or removing. ---
setup
export NYREN_FAKE_STOP_ERR="Failed to stop nyrend.service: boom"
if run > "$work/out" 2>&1; then not_ok "an unconfirmed stop aborts (non-zero)"; else ok "an unconfirmed stop aborts (non-zero)"; fi
unset NYREN_FAKE_STOP_ERR
check "--release-all is NOT invoked when the stop could not be confirmed" '! grep -q "nyrend --release-all" "$log"'
check "nothing is removed when the stop could not be confirmed" '[ -x /usr/local/bin/nyrend ] && [ -e /var/lib/nyren/held.state ] && [ -e /etc/systemd/system/nyrend.service ]'
check "the override dir, grub drop-in and host uninstall copy are KEPT on an unconfirmed-stop abort" '[ -e /etc/systemd/system/nyrend.service.d/licence.conf ] && [ -e /etc/default/grub.d/99-nyren-lsm.cfg ] && [ -e /usr/local/lib/nyren/uninstall.sh ]'

# --- 3b) a broken systemctl / bus error (a bare "No such file") must NOT be read as unit-absence: ABORT. ---
setup
export NYREN_FAKE_STOP_ERR="Failed to connect to bus: No such file or directory"
if run > "$work/out" 2>&1; then not_ok "a bus/binary error (bare 'No such file') aborts, not mistaken for unit-absence"; else ok "a bus/binary error (bare 'No such file') aborts, not mistaken for unit-absence"; fi
unset NYREN_FAKE_STOP_ERR
check "a bare-not-found stop error does not release or remove" '! grep -q "nyrend --release-all" "$log" && [ -x /usr/local/bin/nyrend ] && [ -e /var/lib/nyren/held.state ]'

# --- 3c) a nyrend-NAMED systemctl that is a missing command ("command not found") must still ABORT. ---
setup
export NYREN_FAKE_STOP_ERR="nyrend-systemctl: command not found"
if run > "$work/out" 2>&1; then not_ok "a missing nyrend-named systemctl command aborts (not read as unit-absence)"; else ok "a missing nyrend-named systemctl command aborts (not read as unit-absence)"; fi
unset NYREN_FAKE_STOP_ERR
check "a nyrend-named command-not-found does not release or remove" '! grep -q "nyrend --release-all" "$log" && [ -x /usr/local/bin/nyrend ] && [ -e /var/lib/nyren/held.state ]'

# --- 4) stop reports the unit is not loaded (never installed / already removed): treat as OK, proceed. ---
setup
export NYREN_FAKE_STOP_ERR="Failed to stop nyrend.service: Unit nyrend.service not loaded."
if run > "$work/out" 2>&1; then ok "an absent unit (not loaded) is not an error" ; else not_ok "an absent unit (not loaded) is not an error"; fi
unset NYREN_FAKE_STOP_ERR
check "release still runs and the files are removed after a not-loaded stop" 'grep -q "nyrend --release-all" "$log" && [ ! -e /usr/local/bin/nyrend ] && [ ! -e /var/lib/nyren ]'

# --- 5) binary absent but held state remains: cannot auto-thaw -> ABORT, keep the state. ---
setup
rm -f /usr/local/bin/nyrend
if run > "$work/out" 2>&1; then not_ok "a missing binary with held state aborts (non-zero)"; else ok "a missing binary with held state aborts (non-zero)"; fi
check "the held state is KEPT when the binary is missing" '[ -e /var/lib/nyren/held.state ]'
check "it tells the operator to reinstall and release" 'grep -q "Reinstall nyrend" "$work/out"'

# --- 5b) a set-aside (*.corrupt) state file present: ABORT and KEEP the state directory; rerun aborts again. ---
setup
: > /var/lib/nyren/held.corrupt
if run > "$work/out" 2>&1; then not_ok "a set-aside state file aborts (non-zero)"; else ok "a set-aside state file aborts (non-zero)"; fi
check "release is NOT invoked and the state directory is kept with a set-aside file" '! grep -q "nyrend --release-all" "$log" && [ -e /var/lib/nyren/held.corrupt ] && [ -e /var/lib/nyren/held.state ] && [ -x /usr/local/bin/nyrend ]'
check "it names the set-aside file and points at --force" 'grep -q "set-aside state file" "$work/out" && grep -q -- "--force" "$work/out"'
# An unchanged rerun aborts again (does not validate the emptied file and delete).
if run > "$work/out" 2>&1; then not_ok "an unchanged rerun with a set-aside file aborts again"; else ok "an unchanged rerun with a set-aside file aborts again"; fi
check "the state directory is still kept after the rerun" '[ -e /var/lib/nyren/held.corrupt ] && [ -e /var/lib/nyren/held.state ]'

# --- 5c) --force proceeds past the set-aside file: passes --force to release and removes everything. ---
setup
: > /var/lib/nyren/held.state.corrupt
if run --force > "$work/out" 2>&1; then ok "uninstall --force proceeds past a set-aside file (exit 0)"; else not_ok "uninstall --force proceeds past a set-aside file (exit 0)"; fi
check "--force is passed through to --release-all" 'grep -q "nyrend --release-all --force" "$log"'
check "everything (including the set-aside file and state dir) is removed under --force" '[ ! -e /var/lib/nyren ] && [ ! -e /usr/local/bin/nyrend ]'

# --- 6) Idempotent: nothing installed (no binary, no state) still exits 0 and removes any leftovers. ---
rm -rf /etc/nyren /var/lib/nyren /run/nyren /usr/local/bin/nyrend
: > "$log"
if run > "$work/out2" 2>&1; then ok "a second run with nothing installed is idempotent (exit 0)"; else not_ok "a second run with nothing installed is idempotent (exit 0)"; fi
check "it notes the binary is absent rather than failing" 'grep -q "not present" "$work/out2"'

rm -rf "$work"
[ "$fail" = 0 ] && echo "uninstall-test: all passed"
exit "$fail"
