#!/usr/bin/env bash
# Install nyrend on Ubuntu 24.04 and start it. Idempotent.
# usage: sudo ./install.sh [--check] [--skip-preflight] [--force] [--profile strict|boat|rules-only-wide] [--self-protect] [--licence <key>] [--model-sha256 <hex>] [granite | model path or URL] [control plane host:port | wss://host/path]
# Before writing anything it checks that this host can run nyrend (BTF, kernel 5.8 or later, not
# in a container) and, with --self-protect, that grub can take the LSM list; on a failure it writes
# nothing and says what is missing. --check runs only those checks. --skip-preflight is for image
# builds only (packaging/image.sh), where the running kernel is not the target's.
# If the nyrend installed here is from before v0.1.4 (it keeps no held state across a restart) and is holding
# processes, restarting it here would strand them; the preflight stops and names what it found so you resolve
# it from the console first. --force restarts anyway. A v0.1.4+ daemon persists and re-adopts, so the check is
# skipped (decided from held.state plus the installed binary's --version).
# --licence (or --license) writes the key to /etc/nyren/licence.env (0600); a re-run without it keeps that file.
# The profile (packaging/profiles/<name>.toml) says what this host runs on purpose; default strict,
# or boat on a Boat sandbox (ascii-agent.service).
# --self-protect turns on BPF-LSM self-protection (--enforce) and adds bpf to the kernel's LSM list.
# The model defaults to Nyren-1 Q4_K_M, downloaded from Hugging Face when no model is installed yet.
# `install.sh granite` installs the smaller previous default (Granite 4.0 350M Q4_K_M) for small VMs.
# A model given here always replaces the installed one; --model-sha256 <hex> checks it first.
# The model keeps its file name under /var/lib/nyren (nyrend picks its default threshold by that name)
# and NYREN_MODEL in /etc/nyren/nyrend.env points at it.
# Set NYREN_NO_START=1 to enable the unit without starting it (image builds).
set -euo pipefail

# --check only reads, so it runs as the caller.
PATH=$PATH:/usr/sbin:/sbin
elevate=1
for arg in "$@"; do [ "$arg" != --check ] || elevate=; done
[ -z "$elevate" ] || [ "$(id -u)" = 0 ] || exec sudo NYREN_NO_START="${NYREN_NO_START:-}" "$0" "$@"

here=$(cd "$(dirname "$0")" && pwd)
die() { echo "install.sh: $*" >&2; exit 1; }
profile=strict
profile_given=
self_protect=
licence=
model_sha256=
check_only=
preflight=1
force=
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
    --profile) [ $# -ge 2 ] || die "--profile needs a name"; profile=$2; profile_given=1; shift 2 ;;
    --self-protect) self_protect=1; shift ;;
    --check) check_only=1; shift ;;
    --skip-preflight) preflight=; shift ;;
    --force) force=1; shift ;;
    --licence|--license) [ $# -ge 2 ] || die "$1 needs a key"; licence=$2; shift 2 ;;
    --model-sha256) [ $# -ge 2 ] || die "--model-sha256 needs a checksum"; model_sha256=$2; shift 2 ;;
    -?*) die "unknown option $1" ;;
    *) break ;;
  esac
done
[ $# -le 2 ] || die "too many arguments: options go before the model and the control plane"
for arg in "$@"; do
  case "$arg" in -?*) die "options go before the model and the control plane: $arg" ;; esac
done
default_model=https://huggingface.co/nyren/nyren-1/resolve/62f30c9e812feef7a7d21a258bd4014406d639c5/nyren-1-Q4_K_M.gguf
default_model_sha256=c2216544af0df1860b13a805398fa8a979f2159e5eee833679d0f10810174fd2
# The smaller previous default, for VMs too small for Nyren-1: `install.sh granite` installs it.
granite_model=https://huggingface.co/ibm-granite/granite-4.0-350m-GGUF/resolve/e9eb7109c8415b16669bb0a2207c151babc4d18a/granite-4.0-350m-Q4_K_M.gguf
granite_model_sha256=771c588a49607f274a2bba3185733607ebe6f74b996ab90e2d6bee0d98bcec52
model=${1:-}
control_plane=${2:-}
# `granite` is a shorthand for the pinned Granite URL + checksum (the smaller previous default).
if [ "$model" = granite ]; then
  model=$granite_model
  model_sha256=$granite_model_sha256
fi
[ -z "$model_sha256" ] || [ -n "$model" ] || die "--model-sha256 checks a model given after it"

# A Boat sandbox: systemd is running and ascii-agent.service has a unit file. In a chroot (an image
# build) systemctl ignores the query and still exits 0, so only a unit file it names counts.
boat_agent() {
  [ -d "${NYREN_RUN_SYSTEMD:-/run/systemd/system}" ] || return 1
  local unit
  unit=$(systemctl show -p FragmentPath --value ascii-agent.service 2>/dev/null) || return 1
  [ -n "$unit" ] && [ -f "$unit" ]
}
if [ -z "$profile_given" ] && boat_agent; then
  profile=boat
  echo "Boat agent detected and no --profile given: using the boat profile (--profile <name> picks another)."
fi

# Whether a restart here is safe because the daemon keeps its held state across one (v0.1.4+ persists and
# re-adopts). Decided from two DURABLE, local signals, executing NOTHING reached through a pid or /proc (a
# process could spoof a name, and a pid can be reused — never exec a binary found that way as root):
#   1. the held-state file exists (only a v0.1.4+ daemon writes it); AND
#   2. the installer-managed binary at /usr/local/bin/nyrend — root-owned, so safe to run — reports >= 0.1.4
#      (run with a timeout).
# Both are required, which rules out the two single-stale cases: a held.state left by a daemon since
# downgraded or removed, and an on-disk binary newer than a still-running older daemon (a half-done upgrade).
# Accepted residual: if BOTH are stale at once — a prior >= 0.1.4 life left the state file, a downgrade did
# not remove it, and a binary was then swapped to >= 0.1.4 without a restart — the two agree while both are
# stale and the check is skipped. That history is outside the installer-managed flow (install.sh checks
# before it overwrites), and it is the accepted cost of not probing a pid/process (see v0.1.5 residuals).
daemon_persists() {
  local bin=${NYREN_BIN:-/usr/local/bin/nyrend} state=${NYREN_STATE:-/var/lib/nyren/held.state} real v
  [ -z "${NYREN_FORCE_SCAN:-}" ] || return 1 # operator forces the scan to run, never skip
  [ -e "$state" ] || return 1
  # Resolve any symlink to the real file, then OWN and EXEC that same path, so the ownership check cannot be
  # fooled by a root-owned symlink pointing at a non-root target. Only a root-owned binary is executed.
  real=$(readlink -f "$bin" 2>/dev/null) || return 1
  [ -n "$real" ] && [ -x "$real" ] || return 1
  [ "$(stat -c %u "$real" 2>/dev/null)" = 0 ] || return 1
  v=$(timeout 5 "$real" --version 2>/dev/null) || return 1
  v=$(printf '%s\n' "$v" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
  [ -n "$v" ] || return 1
  # v >= 0.1.4 when 0.1.4 sorts first of the two.
  [ "$(printf '%s\n0.1.4\n' "$v" | sort -V | head -n1)" = 0.1.4 ]
}

# Processes a running nyrend is holding that a restart would strand: a frozen cgroup (a unit- or scope-mode
# freeze — nyrend freezes system.slice units, but the scan covers the whole cgroup tree so no slice, scope
# or nesting can hide one) or a group-stopped process, state T, in any cgroup (a pid-mode SIGSTOP).
# Over-detects on purpose — a false positive costs a --force, a false negative strands a real hold with
# nothing left to thaw it. Prints one finding per line (capping the stopped-process list) and returns 0 when
# it found any. Reads $sysfs / $proc so a test can point them at fixtures. (A pid-mode hold of a process
# still in uninterruptible sleep D would read D, not T; it is not detected here, and scanning for every D
# would flag unrelated I/O waits — accepted, and it resolves to T once the I/O completes.)
held_holds() {
  local found=() f line rest state pid comm n=0
  while IFS= read -r f; do
    [ -r "$f" ] || continue
    [ "$(cat "$f" 2>/dev/null)" = 1 ] || continue
    f=${f%/cgroup.freeze}
    found+=("frozen cgroup ${f#"$sysfs"/fs/cgroup/}")
  done < <(find "$sysfs/fs/cgroup" -name cgroup.freeze 2>/dev/null)
  for st in "$proc"/[0-9]*/stat; do
    line=$(cat "$st" 2>/dev/null) || continue
    rest=${line##*') '} # the fields after "(comm) "; comm itself may hold spaces or parens
    state=${rest%% *}
    [ "$state" = T ] || continue # T is group-stopped (SIGSTOP); t (ptrace-stop) is a debugger's, not ours
    n=$((n + 1))
    if [ "$n" -le 5 ]; then
      pid=${st#"$proc"/}
      pid=${pid%/stat}
      comm=${line#*'('}
      comm=${comm%%')'*}
      found+=("stopped process $pid ($comm)")
    fi
  done
  [ "$n" -gt 5 ] && found+=("… and $((n - 5)) more stopped process(es)")
  [ ${#found[@]} -gt 0 ] || return 1
  printf '%s\n' "${found[@]}"
}
case "$profile" in ''|*/*) die "unknown profile '$profile'" ;; esac
[ -f "$here/profiles/$profile.toml" ] || die "unknown profile '$profile': $here/profiles/$profile.toml does not exist"

# The eBPF programs need the kernel's BTF and ring buffers (5.8); BPF does not load in a container.
sysfs=${NYREN_SYSFS:-/sys}
proc=${NYREN_PROC:-/proc}
kernel=${NYREN_KERNEL:-$(uname -r)}
lsm_list=
missing=()
# --check always checks.
[ -z "$check_only" ] || preflight=1
if [ -n "$preflight" ]; then
  [ -r "$sysfs/kernel/btf/vmlinux" ] ||
    missing+=("$sysfs/kernel/btf/vmlinux is missing: this kernel was built without BTF (CONFIG_DEBUG_INFO_BTF=y)")
  major=${kernel%%.*}
  minor=${kernel#*.}
  minor=${minor%%[!0-9]*}
  case "$major.$minor" in
    *[!0-9.]*|.*|*.) missing+=("cannot read the kernel version from '$kernel'; 5.8 or later is needed") ;;
    *) [ "$major" -gt 5 ] || { [ "$major" = 5 ] && [ "$minor" -ge 8 ]; } ||
         missing+=("kernel $kernel is too old: 5.8 or later is needed (BPF ring buffers)") ;;
  esac
  if command -v systemd-detect-virt >/dev/null; then
    # WSL2 runs its own kernel, where BPF loads like on a VM.
    if container=$(systemd-detect-virt --container 2>/dev/null) && [ "$container" != wsl ]; then
      missing+=("this is a container ($container): nyrend loads eBPF programs into the kernel and runs on the VM or host itself")
    fi
  elif [ -e /.dockerenv ] || [ -e /run/.containerenv ]; then
    missing+=("this is a container: nyrend loads eBPF programs into the kernel and runs on the VM or host itself")
  fi
fi
# Memory / disk advisory (never blocks): Nyren-1 Q4_K_M needs ~0.9 GiB resident to load (measured on a
# 4-vCPU VM, ~0.87 GiB) and ~520 MiB of disk under /var/lib/nyren. Warn when the host is too small so
# the default model will not load (nyrend then runs on rules and guards). Granite 4.0 350M is far
# smaller: install it on a small VM with `./install.sh granite`.
if [ -n "$preflight" ]; then
  # Which model this run would actually download: the Nyren-1 default (nothing given and none
  # installed, or the default URL asked for by name), or Granite via the keyword. A custom model, or
  # a re-run that keeps the installed one, has unknown/own size and gets no advisory.
  have=$( { sed -n 's/^NYREN_MODEL=[[:space:]]*//p' /etc/nyren/nyrend.env 2>/dev/null | tail -n 1 | sed 's/[[:space:]]*$//; s/^["'"'"']//; s/["'"'"']$//'; } || true)
  adv=
  mdl=; need_mib=0; disk_mib=0
  if [ "$model" = "$granite_model" ]; then
    adv=1; mdl="Granite 4.0 350M Q4_K_M"; need_mib=512; disk_mib=300
  elif [ "$model" = "$default_model" ] || { [ -z "$model" ] && { [ -z "$have" ] || [ ! -s "$have" ]; }; }; then
    adv=1; mdl="Nyren-1 Q4_K_M"; need_mib=1024; disk_mib=600
  fi
  if [ -n "$adv" ]; then
    memkb=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\).*/\1/p' "${NYREN_MEMINFO:-$proc/meminfo}" 2>/dev/null || true)
    if [ -n "$memkb" ] && [ "$memkb" -lt $((need_mib * 1024)) ]; then
      echo "install.sh: note: this host has $((memkb / 1024)) MiB of RAM; the model ($mdl) needs about $need_mib MiB to load. It may not load, leaving nyrend on rules and guards only." >&2
      [ "$mdl" = "Granite 4.0 350M Q4_K_M" ] || echo "install.sh: note: for a small VM install the smaller previous default: ./install.sh granite" >&2
    fi
    availkb=$(df -Pk /var/lib 2>/dev/null | awk 'NR==2{print $4}' || true)
    if [ -n "$availkb" ] && [ "$availkb" -lt $((disk_mib * 1024)) ]; then
      echo "install.sh: note: only $((availkb / 1024)) MiB free under /var/lib; the model download needs about $disk_mib MiB." >&2
    fi
  fi
fi
if [ -n "$self_protect" ]; then
  # The bpf LSM joins the LSMs active now, in their order, so none of them is dropped at the reboot.
  if [ -r "$sysfs/kernel/security/lsm" ] && lsm_list=$(tr -d ' \n' 2>/dev/null < "$sysfs/kernel/security/lsm"); then
    case ",$lsm_list," in *,bpf,*) ;; *) lsm_list=${lsm_list:+$lsm_list,}bpf ;; esac
  else
    missing+=("--self-protect: cannot read the active LSMs from $sysfs/kernel/security/lsm")
  fi
  if grep -q '^# CONFIG_BPF_LSM is not set' "${NYREN_BOOT:-/boot}/config-$kernel" 2>/dev/null; then
    missing+=("--self-protect: kernel $kernel is built without the bpf LSM (CONFIG_BPF_LSM), so it cannot be turned on; install without --self-protect")
  fi
  # An lsm= the administrator staged for the next boot is theirs to change.
  staged=$(grep -lE '^[^#]*lsm=' /etc/default/grub /etc/default/grub.d/*.cfg 2>/dev/null | grep -v '/99-nyren-lsm\.cfg$' || true)
  [ -z "$staged" ] ||
    missing+=("--self-protect: $(echo $staged) already sets lsm= for the next boot; add bpf to that list yourself, then install without --self-protect and add --enforce to NYREND_ARGS in /etc/nyren/nyrend.env")
  command -v update-grub >/dev/null && [ -f /etc/default/grub ] ||
    missing+=("--self-protect: no update-grub and /etc/default/grub here; add 'lsm=${lsm_list:-<active LSMs>,bpf}' to the kernel command line your own way, then install without --self-protect and add --enforce to NYREND_ARGS in /etc/nyren/nyrend.env")
fi
if [ ${#missing[@]} -gt 0 ]; then
  echo "install.sh: this host cannot run nyrend, nothing was installed:" >&2
  printf '  - %s\n' "${missing[@]}" >&2
  exit 1
fi
# A running nyrend from before v0.1.4 keeps no held state across a restart, so the `systemctl restart` below
# would strand whatever it is holding (frozen cgroups / stopped pids) with no way left to thaw it. A v0.1.4+
# daemon persists and re-adopts, so that case is safe and skipped (decided from held.state plus the installed binary's own
# version, not a state file). Stop before writing anything and name what was found, so the operator resolves
# it from the console first; --force restarts regardless.
if [ -n "$preflight" ] && [ -z "$force" ]; then
  if daemon_persists; then
    # The rare combined-stale case (a downgrade left held.state AND the binary was swapped without a
    # restart) could skip this wrongly; NYREN_FORCE_SCAN=1 runs the scan regardless (see daemon_persists).
    echo "install.sh: held-process scan skipped — a v0.1.4+ daemon persists and re-adopts across the restart. Run NYREN_FORCE_SCAN=1 ./install.sh --check to scan anyway."
  elif holding=$(held_holds); then
    {
      echo "install.sh: nyrend is holding processes that restarting it now would strand, and the running"
      echo "  version does not keep held state across a restart. Found:"
      echo "$holding" | sed 's/^/  - /'
      echo "  Resolve these from the nyren console first (thaw or kill the incidents), then re-run install.sh,"
      echo "  or re-run with --force to restart anyway — that leaves them frozen with nothing to thaw them."
    } >&2
    exit 1
  fi
fi
if [ -n "$check_only" ]; then
  echo "install.sh: this host can run nyrend"
  exit 0
fi

# A running nyrend freezes whoever writes its files and, with --enforce, refuses the stop signal,
# unless the kill switch is set; it reports the switch. Set from here until the restart.
switch=
part=
cleanup() {
  [ -z "$part" ] || rm -f "$part"
  [ -z "$switch" ] || rm -f /run/nyren/disable-enforce
}
trap cleanup EXIT
if pgrep -x nyrend >/dev/null && [ ! -e /run/nyren/disable-enforce ]; then
  install -d /run/nyren && switch=1 && touch /run/nyren/disable-enforce && sleep 2
fi
install -d -m 0755 /etc/nyren /var/lib/nyren
if [ -n "$licence" ]; then
  (umask 077; printf 'NYREN_LICENCE_KEY=%s\n' "$licence" > /etc/nyren/licence.env)
  chown root:root /etc/nyren/licence.env
  chmod 0600 /etc/nyren/licence.env
fi
install -m 0755 "$here/nyrend" /usr/local/bin/nyrend
# Place a matching uninstall.sh on the host in the SAME step as the binary, so an air-gapped host
# can tear nyrend down with no network, and a normal re-run (a dist that contains it) replaces it
# alongside the binary so the two never drift. If a hand-assembled dist lacks it, the guard keeps
# any copy already on the host rather than strand an offline host with no teardown at all: the
# script targets only stable paths (the binary, /var/lib/nyren, the unit files, the grub drop-in)
# and defers version-specific work to `$bin --release-all`, so a copy from another v0.1.x dist is
# still correct. (A cross-series path change would need a version marker; out of scope here.)
if [ -f "$here/uninstall.sh" ]; then
  # Best-effort: offline teardown is a convenience, so a read-only /usr/local/lib must not fail the
  # whole install (the daemon itself still installs). The teardown-path notice below prints only
  # when the copy is actually present, so a skipped copy is never advertised.
  install -D -m 0755 "$here/uninstall.sh" /usr/local/lib/nyren/uninstall.sh \
    || echo "install.sh: could not place /usr/local/lib/nyren/uninstall.sh; offline teardown will need the network"
fi
install -m 0644 "$here/profiles/$profile.toml" /etc/nyren/profile.toml

[ -f /etc/nyren/nyrend.env ] || install -m 0644 "$here/nyrend.env.in" /etc/nyren/nyrend.env
installed=$(sed -n 's/^NYREN_MODEL=[[:space:]]*//p' /etc/nyren/nyrend.env | tail -n 1 | sed 's/[[:space:]]*$//')
installed=${installed#[\"\']}
installed=${installed%[\"\']}
if [ -z "$model" ] && { [ -z "$installed" ] || [ ! -s "$installed" ]; }; then
  model=$default_model
  model_sha256=$default_model_sha256
fi
if [ -n "$model" ]; then
  name=$model
  case "$model" in http://*|https://*) name=${name%%[?#]*} ;; esac
  name=${name##*/}
  name=$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' _)
  case "$name" in ''|.*) name=model.gguf ;; *.gguf) ;; *) name=$name.gguf ;; esac
  dest=/var/lib/nyren/$name
  part=$(mktemp /var/lib/nyren/.model.XXXXXX)
  case "$model" in
    http://*|https://*) curl -fsSL -o "$part" "$model" ;;
    *) cp "$model" "$part" ;;
  esac
  if [ -n "$model_sha256" ] && ! echo "$model_sha256  $part" | sha256sum -c --status; then
    echo "install.sh: $model does not match sha256 $model_sha256, model not installed" >&2
    exit 1
  fi
  if [ "$(head -c 4 "$part")" != GGUF ]; then
    echo "install.sh: $model is not a GGUF file, model not installed" >&2
    exit 1
  fi
  chmod 0644 "$part"
  mv "$part" "$dest"
  part=
  if grep -q '^NYREN_MODEL=' /etc/nyren/nyrend.env; then
    sed -i "s|^NYREN_MODEL=.*|NYREN_MODEL=$dest|" /etc/nyren/nyrend.env
  else
    echo "NYREN_MODEL=$dest" >> /etc/nyren/nyrend.env
  fi
  if [ "$(dirname "$installed")" = /var/lib/nyren ] && [ -f "$installed" ] && [ ! "$installed" -ef "$dest" ]; then
    rm -f "$installed"
  fi
fi

# Without an address, an existing file is left as it is.
if [ -n "$control_plane" ]; then
  if grep -q "^NYREN_CONTROL_PLANE=" /etc/nyren/nyrend.env; then
    esc=$(printf '%s' "$control_plane" | sed 's/[\\|&]/\\&/g')
    sed -i "s|^NYREN_CONTROL_PLANE=.*|NYREN_CONTROL_PLANE=$esc|" /etc/nyren/nyrend.env
  else
    echo "NYREN_CONTROL_PLANE=$control_plane" >> /etc/nyren/nyrend.env
  fi
  sed -i '/^NYREN_GATEWAY=/d' /etc/nyren/nyrend.env
fi
sed -i '/^NYREND_ARGS=/s/ *--dry-run//' /etc/nyren/nyrend.env
if [ -n "$self_protect" ]; then
  install -d -m 0755 /etc/default/grub.d
  echo "GRUB_CMDLINE_LINUX_DEFAULT=\"\$GRUB_CMDLINE_LINUX_DEFAULT lsm=$lsm_list\"" > /etc/default/grub.d/99-nyren-lsm.cfg
  update-grub
  grep -q '^NYREND_ARGS=.*--enforce' /etc/nyren/nyrend.env || sed -i '/^NYREND_ARGS=/s/$/ --enforce/' /etc/nyren/nyrend.env
  if grep -qw bpf "$sysfs/kernel/security/lsm"; then
    echo "install.sh: self-protection on (bpf LSM active). Kill switch (the unit creates /run/nyren, so this works once nyrend has started, even with no control plane): touch /run/nyren/disable-enforce"
  else
    echo "install.sh: self-protection set; reboot needed before it is active (bpf is not in the LSM list yet). Kill switch (the unit creates /run/nyren, so this works once nyrend has started, even with no control plane): touch /run/nyren/disable-enforce"
  fi
fi

install -m 0644 "$here/nyren.slice" /etc/systemd/system/nyren.slice
install -m 0644 "$here/nyrend.service" /etc/systemd/system/nyrend.service
systemctl enable nyrend
if [ -n "${NYREN_NO_START:-}" ]; then
  [ -n "$switch" ] && rm -f /run/nyren/disable-enforce
  exit 0
fi
systemctl daemon-reload
systemctl restart nyrend
[ -n "$switch" ] && rm -f /run/nyren/disable-enforce
if [ -e /usr/local/lib/nyren/uninstall.sh ]; then
  echo "install.sh: to remove nyrend later, even with no network: sudo /usr/local/lib/nyren/uninstall.sh"
fi
systemctl --no-pager --lines=0 status nyrend
