#!/usr/bin/env bash
# Uninstall nyrend. It resumes/thaws every process nyrend is holding BEFORE it removes the binary and files,
# so a host is never left with frozen / SIGSTOP'd processes and nothing on it to thaw them. Run as root.
#
# Ordering: stop the unit FIRST, THEN `nyrend --release-all`, THEN remove files. Stopping first is required —
# a live daemon's tamper re-assert would immediately re-freeze any hold this thaws. nyrend keeps its held
# state across the stop (it persists to /var/lib/nyren/held.state and does NOT thaw on shutdown — that is the
# whole point of the restart fix), so the holds are still there to thaw from the state file after the stop.
# The release runs while the binary and state file still exist; only then are they removed.
#
# Fail CLOSED: if the unit cannot be confirmed stopped, `--release-all` fails (a live process it could not
# resume), or a set-aside (*.corrupt) state file is present (holds may exist that nyrend no longer tracks),
# the script ABORTS and keeps the binary + state directory. `--force` (you have verified nothing is held)
# overrides the set-aside / missing-binary refusals. A plain restart never releases anything (only this
# script / `nyrend --release-all` does). Idempotent.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "uninstall.sh: run as root (it stops nyrend and removes system files)" >&2; exit 1; }

force=0
for a in "$@"; do case $a in --force) force=1 ;; esac; done

bin=${NYREN_BIN:-/usr/local/bin/nyrend}
systemctl=${NYREN_SYSTEMCTL:-systemctl}
# The CLI (`nyrend --release-all`) and the cleanup below both use this fixed path; it is not
# configurable, to stay in step with the binary. Overriding it would let cleanup delete the real
# default while the check pointed elsewhere.
state=/var/lib/nyren/held.state
state_dir=$(dirname "$state")

# A set-aside (*.corrupt) state file means a prior load — a detected-and-aborted teardown, or any ordinary
# daemon start — moved a corrupt/unknown state file aside, so held processes may exist that nyrend no longer
# tracks. Refuse to release OR delete the state directory while one is present (so a rerun after a detected
# failure cannot strand them); `--force` proceeds. This also covers the case where the binary is already gone.
# EXACT parity with the Rust `corrupt_aside` matcher: held.corrupt / held.state.corrupt and their
# `.<digits>` numbered variants only (not a broader stem like held.corruption or held.corrupt.1x).
# Enumerate the directory ONCE with `find -print0` (newline-safe — unlike a line-oriented listing)
# and filter with the exact regex. Fail CLOSED: if the state directory exists but cannot be
# enumerated, abort rather than assume none.
aside=""
if [ -d "$state_dir" ]; then
  # A SINGLE error-checked enumeration (no probe-then-rescan that could diverge): `find` lists the
  # directory's entries once; on a non-zero exit (permission or a transient/persistent I/O error)
  # the `|| printf` appends a sentinel, and we ABORT fail-closed — BEFORE the unit is stopped or
  # disabled, unit files are removed, or the state dir is deleted — rather than mistake a failed
  # read for "no aside". `-print0` is newline-safe; find lists a symlink ENTRY without following
  # it, so a dangling held.corrupt is caught. Names are matched against the EXACT Rust rule
  # (held.corrupt / held.state.corrupt and their `.<digits>` variants only).
  enum_err=0
  while IFS= read -r -d '' entry; do
    if [ "$entry" = "__ENUM_FAILED__" ]; then enum_err=1; break; fi
    n=${entry##*/}
    if [[ $n =~ ^held(\.state)?\.corrupt(\.[0-9]+)?$ ]]; then aside="$entry"; break; fi
  done < <(find "$state_dir" -maxdepth 1 -mindepth 1 -print0 2>/dev/null || printf '%s\0' "__ENUM_FAILED__")
  if [ "$enum_err" = 1 ]; then
    echo "uninstall.sh: cannot enumerate the state directory $state_dir to check for a set-aside file; aborting (fail closed)." >&2
    exit 1
  fi
fi
if [ -n "$aside" ] && [ "$force" = 0 ]; then
  echo "uninstall.sh: a set-aside state file ($aside) is present — an earlier load set aside a corrupt/unknown state file, so held processes may exist that nyrend no longer tracks. Refusing; the state directory is KEPT. Investigate it; if you have verified nothing is held, rerun 'uninstall.sh --force'." >&2
  exit 1
fi

# 1) Stop the unit and CONFIRM it stopped before releasing anything — a running daemon's tamper re-assert
# would re-freeze what we thaw. `systemctl stop` is synchronous, so a zero exit means stopped; a non-zero exit
# is fine ONLY when it says the unit itself does not exist (never installed, or a prior run removed it). Any
# other non-zero exit — a broken/absent systemctl, a bus error, a running daemon it could not stop — must
# ABORT: we cannot confirm nothing will re-freeze a thawed hold. So match only systemd's unit-absence
# wording ("not loaded" / "could not be found"), anchored to the unit name — never a bare "not found" /
# "No such file", which a shell `command not found`, a missing systemctl binary, or a
# `Failed to connect to bus: No such file or directory` would also produce (even for a nyrend-named
# systemctl command, e.g. "nyrend-systemctl: command not found").
if ! stop_err=$("$systemctl" stop nyrend 2>&1 1>/dev/null); then
  case $stop_err in
    *"nyrend"*"not loaded"*|*"nyrend"*"could not be found"*) : ;; # the unit does not exist: nothing to stop
    *)
      echo "uninstall.sh: could not confirm nyrend is stopped (${stop_err:-unknown error}); aborting so a running daemon cannot re-freeze a thawed hold. Stop it and rerun." >&2
      exit 1
      ;;
  esac
fi

# 2) Resume/thaw every held + pending target while the binary and state still exist. A non-zero exit is a REAL
# failure (a live process that could not be resumed); ABORT and keep the binary + state so a rerun retries —
# never remove them with something possibly still frozen.
rel=(--release-all)
[ "$force" = 1 ] && rel+=(--force)
if [ -x "$bin" ]; then
  "$bin" "${rel[@]}" || {
    echo "uninstall.sh: '$bin ${rel[*]}' failed; some processes may still be frozen. The binary and $state have been KEPT — fix the cause and rerun uninstall (or '$bin ${rel[*]}') before removing them." >&2
    exit 1
  }
elif [ -e "$state" ] && [ "$force" = 0 ]; then
  # No binary to release with, but a record of holds remains: removing it now could strand frozen processes.
  echo "uninstall.sh: $bin is not present but held state ($state) remains; cannot auto-thaw. Reinstall nyrend and run 'nyrend --release-all', then rerun uninstall, or rerun 'uninstall.sh --force' if you have verified nothing is held. KEEPING $state." >&2
  exit 1
elif [ -e "$state" ]; then
  echo "uninstall.sh: --force: $bin absent and held state present; removing anyway (operator asserts nothing is held)." >&2
else
  echo "uninstall.sh: $bin is not present and no held state remains; nothing to release." >&2
fi

# 3) Everything released (or nothing was held): remove the unit and files. Idempotent.
"$systemctl" disable nyrend 2>/dev/null || true
# Note whether --self-protect's grub drop-in was ever placed, so the reboot note below prints ONLY
# when it was: an install without --self-protect never creates it, so the note was noise there.
grub_dropin=/etc/default/grub.d/99-nyren-lsm.cfg
# -e is false for a dangling symlink; -L catches that too, so a symlinked drop-in still counts.
had_grub_dropin=0
{ [ -e "$grub_dropin" ] || [ -L "$grub_dropin" ]; } && had_grub_dropin=1
rm -f /etc/systemd/system/nyrend.service /etc/systemd/system/nyren.slice
# Remove the grub drop-in in its OWN rm, immediately before the note — not bundled with the unit
# files (whose rm could fail first on a read-only mount, delete the drop-in, and exit under `set -e`
# before the note) and not at the end (a later removal that fails would also skip it). Either way a
# retry would find the drop-in already gone and never print the reminder.
rm -f "$grub_dropin"
if [ "$had_grub_dropin" = 1 ]; then
  echo "uninstall.sh: --self-protect had added bpf to the kernel LSM list; that persists until the next"
  echo "  boot. Its grub drop-in ($grub_dropin) has been removed, so run update-grub and reboot to drop it."
fi
# Remove the hosted installer's override (nyrend.service.d/licence.conf — an EnvironmentFile
# *reference*, not the key; the key is in /etc/nyren/licence.env, removed below with /etc/nyren),
# then rmdir the directory ONLY if it is now empty, so an operator's own `systemctl edit nyrend`
# drop-ins in the same standard override dir are preserved. Skip entirely when the override dir is
# a SYMLINK: an operator may have pointed it at a shared drop-in dir, which is not ours to touch.
svc_d=/etc/systemd/system/nyrend.service.d
if [ -d "$svc_d" ] && [ ! -L "$svc_d" ]; then
  rm -f "$svc_d/licence.conf"
  rmdir "$svc_d" 2>/dev/null || true
fi
"$systemctl" daemon-reload 2>/dev/null || true
rm -f "$bin"
rm -rf /etc/nyren /var/lib/nyren /run/nyren
# Remove our own installed copy LAST: a running script keeps executing after its file is unlinked,
# so the rest of this run still completes. The lib dir goes too when empty. install.sh places this
# copy for offline teardown; a dev running uninstall.sh from a dist/checkout simply has no such copy.
# Tolerant of failure (|| true): teardown has already removed the daemon by here, so a read-only
# /usr/local/lib must NOT make the whole run exit non-zero and skip the completion message — the
# worst case is a stray script left on a read-only mount, which the operator clears by hand.
rm -f /usr/local/lib/nyren/uninstall.sh 2>/dev/null || true
rmdir /usr/local/lib/nyren 2>/dev/null || true

echo "uninstall.sh: nyrend removed."
