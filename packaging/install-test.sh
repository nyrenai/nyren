#!/usr/bin/env bash
# shellcheck disable=SC2034 # out, code and default_model are read by the checks through eval
# Tests of install.sh. It writes to /etc, /usr/local/bin and /var/lib, so it runs only as root in a
# throwaway container; systemctl, curl, pgrep, update-grub and systemd-detect-virt are stubs that log their
# arguments. The preflight reads a fake /sys under $work/sys and a kernel version from NYREN_KERNEL.
# usage: docker run --rm -e NYREN_INSTALL_TEST=1 -v "$PWD:/src:ro" ubuntu:24.04 bash /src/packaging/install-test.sh
set -euo pipefail

[ "${NYREN_INSTALL_TEST:-}" = 1 ] && [ "$(id -u)" = 0 ] && [ -f /.dockerenv ] || {
  echo "install-test.sh: run as root in a throwaway container with NYREN_INSTALL_TEST=1 (see the usage line)" >&2
  exit 2
}

src=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
pkg=$work/packaging
stubs=$work/stubs
log=$work/log
mkdir -p "$pkg" "$stubs"
cp -R "$src/install.sh" "$src/uninstall.sh" "$src/nyrend.env.in" "$src/nyrend.service" "$src/nyren.slice" "$src/profiles" "$pkg/"
printf '#!/bin/sh\necho nyrend\n' > "$pkg/nyrend"
echo GGUFlocal > "$work/local.gguf"
echo GGUFspaced > "$work/nyren-1 preview.gguf"
default_model=$(sed -n 's/^default_model=//p' "$src/install.sh")
default_name=${default_model##*/}
# The curl stub writes GGUF and the URL, so the default model's checksum becomes that of those.
stub_sha=$(printf 'GGUF%s\n' "$default_model" | sha256sum | cut -d' ' -f1)
sed -i "s/^default_model_sha256=.*/default_model_sha256=$stub_sha/" "$pkg/install.sh"

stub() { printf '#!/bin/sh\n%s\n' "$2" > "$stubs/$1"; chmod +x "$stubs/$1"; }
stub pgrep '[ -n "${STUB_RUNNING:-}" ] && echo "${STUB_PID:-4242}"'
stub update-grub 'echo "update-grub $*" >> "$LOG"'
stub systemd-detect-virt '[ -n "${STUB_CONTAINER:-}" ] || { echo none; exit 1; }; echo "$STUB_CONTAINER"'
sys=$work/sys
mkdir -p "$sys/kernel/btf" "$sys/kernel/security"
echo BTF > "$sys/kernel/btf/vmlinux"
echo lockdown,capability,landlock,yama,apparmor > "$sys/kernel/security/lsm"
# An empty /proc fixture so the held-state preflight finds no stopped pids unless a test adds one; a test
# points NYREN_PROC at its own fixture to drive the check.
procfix=$work/proc
mkdir -p "$procfix"
mkdir -p /etc/default
[ -e /etc/default/grub ] || touch /etc/default/grub
# systemctl show -p FragmentPath --value ascii-agent.service: the unit file on a Boat sandbox (STUB_BOAT=1),
# nothing elsewhere; in a chroot (STUB_CHROOT=1) systemctl ignores every command and exits 0.
cat > "$stubs/systemctl" <<'EOF'
#!/bin/sh
if [ -n "${STUB_CHROOT:-}" ]; then echo "Running in chroot, ignoring command '$1'" >&2; exit 0; fi
if [ "$*" = "show -p FragmentPath --value ascii-agent.service" ]; then
  [ -z "${STUB_BOAT:-}" ] || echo "$STUB_UNIT"
  exit 0
fi
if [ "$*" = "show -p MainPID --value nyrend.service" ]; then
  echo "${STUB_MAINPID:-0}"
  exit 0
fi
echo "systemctl $*" >> "$LOG"
EOF
chmod +x "$stubs/systemctl"
mkdir -p "$work/run-systemd"
echo '[Service]' > "$work/ascii-agent.service"
# curl -fsSL -o <file> <url>: the file gets GGUF and the URL as its content, or an HTML page for a URL with "login".
stub curl 'echo "curl $*" >> "$LOG"; case "$4" in *login*) echo "<html>" > "$3" ;; *) printf "GGUF%s\n" "$4" > "$3" ;; esac'

fail=0
ok() { echo "ok - $1"; }
not_ok() { echo "not ok - $1"; fail=1; }
check() { if eval "$2"; then ok "$1"; else not_ok "$1"; fi; }

clean() {
  rm -rf /etc/nyren /var/lib/nyren /usr/local/bin/nyrend /usr/local/lib/nyren /etc/systemd/system/nyrend.service /etc/systemd/system/nyren.slice
  mkdir -p /etc/systemd/system /usr/local/bin
}

# run [ENV=value ...] -- [install.sh arguments]; output in $out, exit code in $code.
run() {
  local env=()
  while [ "$1" != -- ]; do env+=("$1"); shift; done
  shift
  : > "$log"
  code=0
  out=$(env PATH="$stubs:$PATH" LOG="$log" NYREN_NO_START=1 NYREN_SYSFS="$sys" NYREN_PROC="$procfix" NYREN_KERNEL=6.8.0-49-generic \
    NYREN_RUN_SYSTEMD="$work/run-systemd" STUB_UNIT="$work/ascii-agent.service" "${env[@]}" bash "$pkg/install.sh" "$@" 2>&1) || code=$?
}

installed_profile() {
  for p in "$pkg"/profiles/*.toml; do
    cmp -s "$p" /etc/nyren/profile.toml && basename "$p" .toml
  done
  return 0
}

clean
run STUB_BOAT=1 --
check "boat sandbox without --profile: exit 0" '[ "$code" = 0 ]'
check "boat sandbox without --profile: says so" 'grep -q "Boat agent detected and no --profile given: using the boat profile" <<< "$out"'
check "boat sandbox without --profile: boat profile installed" '[ "$(installed_profile)" = boat ]'
check "boat sandbox without --profile: not in dry-run" '! grep -q -- --dry-run /etc/nyren/nyrend.env'

clean
run STUB_BOAT=1 -- --profile strict
check "boat sandbox, explicit --profile: exit 0" '[ "$code" = 0 ]'
check "boat sandbox, explicit --profile: no boat message" '! grep -q "Boat agent detected" <<< "$out"'
check "boat sandbox, explicit --profile: strict installed" '[ "$(installed_profile)" = strict ]'

clean
run STUB_CHROOT=1 STUB_BOAT=1 -- --skip-preflight
check "chroot (image build), systemctl exits 0: strict, no boat message" '[ "$code" = 0 ] && [ "$(installed_profile)" = strict ] && ! grep -q "Boat agent detected" <<< "$out"'

clean
run STUB_BOAT=1 NYREN_RUN_SYSTEMD="$work/no-systemd" --
check "systemd not running (container, chroot): strict" '[ "$code" = 0 ] && [ "$(installed_profile)" = strict ]'

clean
run STUB_BOAT=1 STUB_UNIT="$work/missing.service" --
check "ascii-agent named but its unit file missing: strict" '[ "$code" = 0 ] && [ "$(installed_profile)" = strict ]'

clean
run --
check "no boat agent: exit 0" '[ "$code" = 0 ]'
check "no boat agent: strict is the default" '[ "$(installed_profile)" = strict ]'
check "no tailscale step" '! grep -qi tailscale <<< "$out"'
# Offline teardown: install.sh places a matching uninstall.sh on the host, byte-identical to the
# shipped one (so it is the INSTALLED version), 0755, so an air-gapped host can tear down later.
check "offline teardown: uninstall.sh is placed on the host" '[ -e /usr/local/lib/nyren/uninstall.sh ]'
check "offline teardown: the host copy is 0755 and byte-identical to the shipped script" '[ "$(stat -c %a /usr/local/lib/nyren/uninstall.sh)" = 755 ] && cmp -s "$pkg/uninstall.sh" /usr/local/lib/nyren/uninstall.sh'
check "offline teardown: /usr/local/lib/nyren is a root-owned directory" '[ -d /usr/local/lib/nyren ] && [ "$(stat -c %U /usr/local/lib/nyren)" = root ]'

# Upgrade: a re-run replaces a stale/modified host copy with the shipped one (same step as the binary).
echo STALE-OLD-COPY > /usr/local/lib/nyren/uninstall.sh
run --
check "upgrade: a stale host uninstall copy is replaced with the shipped script" 'cmp -s "$pkg/uninstall.sh" /usr/local/lib/nyren/uninstall.sh'

# A dist that lacks uninstall.sh (hand-assembled/partial): the binary still installs; with no prior
# host copy, none is placed and the teardown notice is not printed.
clean
rm -f "$pkg/uninstall.sh"
run --
check "missing uninstall.sh in dist: the binary still installs (exit 0)" '[ "$code" = 0 ] && [ -x /usr/local/bin/nyrend ]'
check "missing uninstall.sh in dist: no host copy placed when none pre-existed" '[ ! -e /usr/local/lib/nyren/uninstall.sh ]'
cp "$src/uninstall.sh" "$pkg/uninstall.sh"   # restore for later cases that cmp against it
# The unit must create its own /run/nyren so the emergency kill switch always has a directory
# (/run is tmpfs; a rebooted host with no control plane configured has nothing else to create it).
check "unit declares RuntimeDirectory=nyren" 'grep -q "^RuntimeDirectory=nyren$" /etc/systemd/system/nyrend.service'
check "unit preserves the runtime dir across restart" 'grep -q "^RuntimeDirectoryPreserve=yes$" /etc/systemd/system/nyrend.service'

for p in "$pkg"/profiles/*.toml; do
  name=$(basename "$p" .toml)
  clean
  run -- --profile "$name"
  check "--profile $name installs" '[ "$code" = 0 ] && [ "$(installed_profile)" = "$name" ]'
done

clean
run -- --profile nope
check "unknown profile: fails" '[ "$code" != 0 ]'
check "unknown profile: names it" 'grep -q "unknown profile '"'"'nope'"'"'" <<< "$out"'
check "unknown profile: installs nothing" '[ ! -e /usr/local/bin/nyrend ] && [ ! -e /etc/nyren/profile.toml ]'

for args in "--profile" "--licence" "--model-sha256" "--model-sha256 abc" "--bogus" "--profile=boat" "x.gguf --self-protect" "a b c" "--profile ../profiles/strict"; do
  clean
  # shellcheck disable=SC2086 # split on purpose
  run -- $args
  check "bad arguments ($args): fail, install nothing" '[ "$code" != 0 ] && [ ! -e /usr/local/bin/nyrend ]'
done

nothing_written() { [ ! -e /usr/local/bin/nyrend ] && [ ! -e /etc/nyren ] && [ ! -e /var/lib/nyren ] && [ ! -e /etc/systemd/system/nyrend.service ] && ! grep -q "^systemctl" "$log"; }
fresh() { clean; rm -rf /etc/nyren /var/lib/nyren /etc/default/grub.d/99-nyren-lsm.cfg; }

fresh
run -- --check
check "--check on a host that can run nyrend: exit 0, says so" '[ "$code" = 0 ] && grep -q "this host can run nyrend" <<< "$out"'
check "--check writes nothing" 'nothing_written'

mv "$sys/kernel/btf/vmlinux" "$sys/kernel/btf/vmlinux.off"
fresh
run --
check "no BTF: fails and names the file" '[ "$code" = 1 ] && grep -q "kernel/btf/vmlinux is missing" <<< "$out"'
check "no BTF: writes nothing" 'nothing_written'
fresh
run -- --skip-preflight
check "no BTF with --skip-preflight: installs" '[ "$code" = 0 ] && [ -e /usr/local/bin/nyrend ]'
fresh
run -- --check --skip-preflight
check "--check ignores --skip-preflight: no BTF still fails" '[ "$code" = 1 ] && nothing_written'
mv "$sys/kernel/btf/vmlinux.off" "$sys/kernel/btf/vmlinux"

for k in 5.4.0-216-generic 4.18.0-553.el8_10.x86_64 garbage; do
  fresh
  run NYREN_KERNEL="$k" -- --check
  check "kernel $k: refused, nothing written" '[ "$code" = 1 ] && grep -q "5.8 or later is needed" <<< "$out" && nothing_written'
done
for k in 5.8.0 5.15.0-130-generic 6.1.0-28-amd64 6.12.48+deb13-amd64 6.8.0-1021-aws 7.0.0; do
  run NYREN_KERNEL="$k" -- --check
  check "kernel $k: accepted" '[ "$code" = 0 ]'
done

fresh
run STUB_CONTAINER=lxc --
check "container: fails, names it, writes nothing" '[ "$code" = 1 ] && grep -q "this is a container (lxc)" <<< "$out" && nothing_written'
run STUB_CONTAINER=wsl -- --check
check "WSL2 is not refused as a container" '[ "$code" = 0 ]'

mv "$sys/kernel/btf/vmlinux" "$sys/kernel/btf/vmlinux.off"
fresh
run STUB_CONTAINER=docker NYREN_KERNEL=5.4.0 --
check "every missing piece is listed at once" '[ "$code" = 1 ] && [ "$(grep -c "^  - " <<< "$out")" = 3 ]'
mv "$sys/kernel/btf/vmlinux.off" "$sys/kernel/btf/vmlinux"

fresh
run -- --self-protect
check "--self-protect: keeps the active LSMs and adds bpf" 'grep -qF "lsm=lockdown,capability,landlock,yama,apparmor,bpf\"" /etc/default/grub.d/99-nyren-lsm.cfg && grep -q "^update-grub" "$log"'
echo lockdown,capability,yama,selinux,bpf > "$sys/kernel/security/lsm"
fresh
run -- --self-protect
check "--self-protect on SELinux with bpf active: same list, SELinux kept" 'grep -qF "lsm=lockdown,capability,yama,selinux,bpf\"" /etc/default/grub.d/99-nyren-lsm.cfg'
check "--self-protect: grub line keeps the existing command line" 'grep -qF "GRUB_CMDLINE_LINUX_DEFAULT=\"\$GRUB_CMDLINE_LINUX_DEFAULT lsm=" /etc/default/grub.d/99-nyren-lsm.cfg'
mv "$sys/kernel/security/lsm" "$sys/kernel/security/lsm.off"
fresh
run -- --self-protect
check "--self-protect without a readable LSM list: fails, writes nothing" '[ "$code" = 1 ] && grep -q "cannot read the active LSMs" <<< "$out" && nothing_written && [ ! -e /etc/default/grub.d/99-nyren-lsm.cfg ]'
mv "$sys/kernel/security/lsm.off" "$sys/kernel/security/lsm"
echo lockdown,capability,landlock,yama,apparmor > "$sys/kernel/security/lsm"
mkdir -p /boot
echo "# CONFIG_BPF_LSM is not set" > /boot/config-6.8.0-49-generic
fresh
run -- --self-protect
check "--self-protect on a kernel without the bpf LSM: fails, writes nothing" '[ "$code" = 1 ] && grep -q "built without the bpf LSM" <<< "$out" && nothing_written'
run -- --check
check "a kernel without the bpf LSM is fine without --self-protect" '[ "$code" = 0 ]'
echo CONFIG_BPF_LSM=y > /boot/config-6.8.0-49-generic
run -- --check --self-protect
check "--self-protect on a kernel with the bpf LSM: passes" '[ "$code" = 0 ]'
rm -f /boot/config-6.8.0-49-generic
cp /etc/default/grub /etc/default/grub.keep
echo 'GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=lockdown,capability,selinux"' >> /etc/default/grub
fresh
run -- --self-protect
check "--self-protect with an lsm= staged in /etc/default/grub: fails, names it, writes nothing" '[ "$code" = 1 ] && grep -q "/etc/default/grub already sets lsm=" <<< "$out" && nothing_written'
mv /etc/default/grub.keep /etc/default/grub
mkdir -p /etc/default/grub.d
echo 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT lsm=old,bpf"' > /etc/default/grub.d/99-nyren-lsm.cfg
run -- --check --self-protect
check "--self-protect: its own earlier drop-in does not count as staged" '[ "$code" = 0 ]'
rm -f /etc/default/grub.d/99-nyren-lsm.cfg
mv /etc/default/grub /etc/default/grub.off
fresh
run -- --self-protect
check "--self-protect without grub: fails, says what to add, writes nothing" '[ "$code" = 1 ] && grep -q "add '"'"'lsm=lockdown,capability,landlock,yama,apparmor,bpf'"'"' to the kernel command line" <<< "$out" && nothing_written'
fresh
run -- --check
check "no grub without --self-protect: fine" '[ "$code" = 0 ]'
mv /etc/default/grub.off /etc/default/grub

model_env() { sed -n 's/^NYREN_MODEL=//p' /etc/nyren/nyrend.env; }

clean
run --
check "first install: downloads the default model" 'grep -qF " $default_model" "$log"'
check "first install: model keeps its file name" '[ "$(cat "/var/lib/nyren/$default_name")" = "GGUF$default_model" ] && [ "$(stat -c %a "/var/lib/nyren/$default_name")" = 644 ]'
check "first install: NYREN_MODEL points at it" '[ "$(model_env)" = "/var/lib/nyren/$default_name" ]'
check "first install: no other model file" '[ "$(ls /var/lib/nyren)" = "$default_name" ]'
run --
check "re-run without a model: no download" '! grep -q "^curl" "$log"'
run -- https://example.com/nyren-1-Q8_0.gguf?download=true
check "re-run with another model URL: downloads it" 'grep -qF "https://example.com/nyren-1-Q8_0.gguf?download=true" "$log"'
check "re-run with another model URL: installed under its own name" '[ "$(model_env)" = /var/lib/nyren/nyren-1-Q8_0.gguf ] && [ "$(cat /var/lib/nyren/nyren-1-Q8_0.gguf)" = "GGUFhttps://example.com/nyren-1-Q8_0.gguf?download=true" ]'
check "re-run with another model URL: the old model is removed" '[ "$(ls /var/lib/nyren)" = nyren-1-Q8_0.gguf ]'
run --
check "re-run without a model keeps the replaced one" '[ "$(model_env)" = /var/lib/nyren/nyren-1-Q8_0.gguf ] && ! grep -q "^curl" "$log"'
run -- https://example.com/login.gguf
check "a URL that serves no GGUF: fails" '[ "$code" != 0 ] && grep -q "is not a GGUF file" <<< "$out"'
check "a URL that serves no GGUF: keeps the model, leaves nothing" '[ "$(model_env)" = /var/lib/nyren/nyren-1-Q8_0.gguf ] && [ "$(ls -A /var/lib/nyren)" = nyren-1-Q8_0.gguf ]'
rm -rf /run/nyren
run STUB_RUNNING=1 -- https://example.com/login.gguf
check "a failed run on a running host lifts its kill switch" '[ "$code" != 0 ] && [ ! -e /run/nyren/disable-enforce ]'
run -- "$work/nyren-1 preview.gguf"
check "a model name with a space keeps its prefix" '[ "$(model_env)" = /var/lib/nyren/nyren-1_preview.gguf ]'
run -- https://example.com/models/incidents
check "a model name always ends in .gguf" '[ "$(model_env)" = /var/lib/nyren/incidents.gguf ] && [ -f /var/lib/nyren/incidents.gguf ]'
run -- "$work/local.gguf"
check "re-run with a local model: replaces the model" '[ "$(model_env)" = /var/lib/nyren/local.gguf ] && [ "$(cat /var/lib/nyren/local.gguf)" = GGUFlocal ] && [ "$(ls -A /var/lib/nyren)" = local.gguf ]'
run -- --model-sha256 "$(sha256sum "$work/local.gguf" | cut -d' ' -f1)" "$work/local.gguf"
check "matching --model-sha256: installs" '[ "$code" = 0 ] && [ "$(model_env)" = /var/lib/nyren/local.gguf ]'
run -- --model-sha256 0000000000000000000000000000000000000000000000000000000000000000 https://example.com/bad.gguf
check "wrong --model-sha256: fails" '[ "$code" != 0 ] && grep -q "does not match sha256" <<< "$out"'
check "wrong --model-sha256: keeps the installed model" '[ "$(model_env)" = /var/lib/nyren/local.gguf ] && [ "$(ls -A /var/lib/nyren)" = local.gguf ]'

clean
mkdir -p /etc/nyren /var/lib/nyren
echo old-granite > /var/lib/nyren/model.gguf
printf 'NYREN_CONTROL_PLANE=wss://control-plane.nyren.ai/v1/uplink\nNYREN_MODEL=/var/lib/nyren/model.gguf\nNYREND_ARGS=\n' > /etc/nyren/nyrend.env
run --
check "host from an older release: re-run keeps model.gguf" '[ "$(model_env)" = /var/lib/nyren/model.gguf ] && [ "$(cat /var/lib/nyren/model.gguf)" = old-granite ] && ! grep -q "^curl" "$log"'
sed -i 's|^NYREN_MODEL=.*|NYREN_MODEL= "/var/lib/nyren/model.gguf" |' /etc/nyren/nyrend.env
run --
check "a quoted NYREN_MODEL is kept too" '! grep -q "^curl" "$log" && [ "$(cat /var/lib/nyren/model.gguf)" = old-granite ]'

clean
sed -i "s/^default_model_sha256=.*/default_model_sha256=0000000000000000000000000000000000000000000000000000000000000000/" "$pkg/install.sh"
run --
check "default model with a wrong checksum: fails, nothing left" '[ "$code" != 0 ] && [ -z "$(ls -A /var/lib/nyren)" ]'
sed -i "s/^default_model_sha256=.*/default_model_sha256=$stub_sha/" "$pkg/install.sh"

clean
mkdir -p /etc/nyren
printf 'NYREN_CONTROL_PLANE=old:1\nNYREN_GATEWAY=old:1\nNYREN_MODEL=/var/lib/nyren/model.gguf\nNYREND_ARGS= --dry-run\n' > /etc/nyren/nyrend.env
run -- "$work/local.gguf" 'wss://cp.example.com/v1/uplink?a=1&b=2'
check "control plane: set" 'grep -qxF "NYREN_CONTROL_PLANE=wss://cp.example.com/v1/uplink?a=1&b=2" /etc/nyren/nyrend.env'
check "control plane: old NYREN_GATEWAY line removed" '! grep -q "^NYREN_GATEWAY=" /etc/nyren/nyrend.env'
check "control plane: --dry-run dropped" 'grep -qx "NYREND_ARGS=" /etc/nyren/nyrend.env'

clean
run -- --licence abc_123
check "licence: written 0600" '[ "$(stat -c %a /etc/nyren/licence.env)" = 600 ] && grep -qx NYREN_LICENCE_KEY=abc_123 /etc/nyren/licence.env'
check "fresh env file has no NYREN_GATEWAY" '! grep -q NYREN_GATEWAY /etc/nyren/nyrend.env'
printf 'NYREN_CONTROL_PLANE=keep:1\nNYREN_GATEWAY=keep:1\nNYREN_MODEL=/var/lib/nyren/model.gguf\nNYREND_ARGS= --enforce\n' > /etc/nyren/nyrend.env
run --
check "re-run without a control plane keeps nyrend.env" 'grep -qx NYREN_CONTROL_PLANE=keep:1 /etc/nyren/nyrend.env && grep -qx NYREN_GATEWAY=keep:1 /etc/nyren/nyrend.env && grep -qx "NYREND_ARGS= --enforce" /etc/nyren/nyrend.env'
check "re-run without --licence keeps licence.env" 'grep -qx NYREN_LICENCE_KEY=abc_123 /etc/nyren/licence.env'
run -- "" wss://cp.example.com/v1/uplink
check "an empty model argument keeps the model and sets the control plane" '[ "$code" = 0 ] && grep -qx NYREN_CONTROL_PLANE=wss://cp.example.com/v1/uplink /etc/nyren/nyrend.env && ! grep -q "^curl" "$log"'
sed -i '/^NYREN_CONTROL_PLANE=/d' /etc/nyren/nyrend.env
run -- "" keep:2
check "a control plane is appended when the line is missing" 'grep -qx NYREN_CONTROL_PLANE=keep:2 /etc/nyren/nyrend.env'

# --- held-state pre-restart check (before v0.1.4, a restart would strand held processes) ---
heldsys=$work/heldsys
mkdir -p "$heldsys/kernel/btf" "$heldsys/kernel/security" "$heldsys/fs/cgroup/system.slice/evil.service" "$heldsys/fs/cgroup/machine.slice/nested.scope/leaf"
cp "$sys/kernel/btf/vmlinux" "$heldsys/kernel/btf/vmlinux"
cp "$sys/kernel/security/lsm" "$heldsys/kernel/security/lsm"
echo 1 > "$heldsys/fs/cgroup/system.slice/evil.service/cgroup.freeze"
echo 0 > "$heldsys/fs/cgroup/machine.slice/nested.scope/leaf/cgroup.freeze"
# Fixtures for the skip rule: the installer-managed binary (NYREN_BIN) and the held-state file (NYREN_STATE).
binver=$work/nyrend-bin
set_bin_version() { printf '#!/bin/sh\necho "nyrend %s"\n' "$1" > "$binver"; chmod +x "$binver"; }
statefile=$work/held.state; : > "$statefile"

clean
run NYREN_SYSFS="$heldsys" --
check "held-state: a frozen system.slice cgroup blocks the install, names it, writes nothing" '[ "$code" = 1 ] && grep -q "frozen cgroup system.slice/evil.service" <<< "$out" && nothing_written'
clean
run NYREN_SYSFS="$heldsys" -- --force
check "held-state: --force installs despite a held hold" '[ "$code" = 0 ] && [ -e /usr/local/bin/nyrend ]'
clean
run NYREN_SYSFS="$heldsys" -- --skip-preflight
check "held-state: --skip-preflight bypasses the check" '[ "$code" = 0 ] && [ -e /usr/local/bin/nyrend ]'
clean
run NYREN_SYSFS="$heldsys" -- --check
check "held-state: --check reports the held hold and writes nothing" '[ "$code" = 1 ] && grep -q "frozen cgroup" <<< "$out" && nothing_written'
# A frozen cgroup OUTSIDE system.slice (a scope, a nested slice) is still caught: the scan is the whole tree.
clean
printf '0' > "$heldsys/fs/cgroup/system.slice/evil.service/cgroup.freeze"
echo 1 > "$heldsys/fs/cgroup/machine.slice/nested.scope/leaf/cgroup.freeze"
run NYREN_SYSFS="$heldsys" --
check "held-state: a frozen cgroup outside system.slice (nested scope) is caught too" '[ "$code" = 1 ] && grep -q "frozen cgroup machine.slice/nested.scope/leaf" <<< "$out" && nothing_written'
echo 1 > "$heldsys/fs/cgroup/system.slice/evil.service/cgroup.freeze"
echo 0 > "$heldsys/fs/cgroup/machine.slice/nested.scope/leaf/cgroup.freeze"
# Skip rule (no pid / no /proc, no binary executed via a pid): held.state present AND the installer-managed
# root-owned binary reports >= 0.1.4. Either signal missing/older, or a non-root-owned binary, runs the check.
clean
set_bin_version 0.1.4
run NYREN_SYSFS="$heldsys" NYREN_BIN="$binver" NYREN_STATE="$statefile" --
check "held-state: held.state + installed binary >= 0.1.4 skips the check (it persists)" '[ "$code" = 0 ] && [ -e /usr/local/bin/nyrend ] && grep -q "scan skipped" <<< "$out"'
# NYREN_FORCE_SCAN runs the scan even when the skip rule would skip (the combined-stale escape hatch).
clean
set_bin_version 0.1.4
run NYREN_FORCE_SCAN=1 NYREN_SYSFS="$heldsys" NYREN_BIN="$binver" NYREN_STATE="$statefile" --
check "held-state: NYREN_FORCE_SCAN=1 runs the scan despite a skip-eligible daemon (blocks)" '[ "$code" = 1 ] && grep -q "frozen cgroup" <<< "$out" && nothing_written'
clean
set_bin_version 0.1.3
run NYREN_SYSFS="$heldsys" NYREN_BIN="$binver" NYREN_STATE="$statefile" --
check "held-state: a pre-0.1.4 installed binary runs the check despite held.state (blocks)" '[ "$code" = 1 ] && grep -q "frozen cgroup" <<< "$out" && nothing_written'
clean
set_bin_version 0.1.4
run NYREN_SYSFS="$heldsys" NYREN_BIN="$binver" NYREN_STATE="$work/no-such-state" --
check "held-state: a 0.1.4 binary but NO held.state runs the check (stale/absent state is not trusted)" '[ "$code" = 1 ] && grep -q "frozen cgroup" <<< "$out" && nothing_written'
clean
set_bin_version 0.1.4
chown 1000:1000 "$binver" 2>/dev/null || true
run NYREN_SYSFS="$heldsys" NYREN_BIN="$binver" NYREN_STATE="$statefile" --
check "held-state: a non-root-owned binary is not executed; the check runs" '[ "$code" = 1 ] && grep -q "frozen cgroup" <<< "$out" && nothing_written'
chown 0:0 "$binver" 2>/dev/null || true

heldproc=$work/heldproc
mkdir -p "$heldproc/4242"
printf '4242 (xmrig) T 1 0 0 0 0\n' > "$heldproc/4242/stat"
clean
run NYREN_PROC="$heldproc" --
check "held-state: a group-stopped (state T) process blocks the install and names it" '[ "$code" = 1 ] && grep -q "stopped process 4242 (xmrig)" <<< "$out" && nothing_written'
clean
mkdir -p "$heldproc/4243"
printf '4243 (bash) t 1 0 0 0 0\n' > "$heldproc/4243/stat"
# A ptrace-stopped (lowercase t) process is a debugger's hold, not ours: it alone must not block.
rm -rf "$heldproc/4242"
run NYREN_PROC="$heldproc" --
check "held-state: a ptrace-stopped (t) process does not block" '[ "$code" = 0 ] && [ -e /usr/local/bin/nyrend ]'

rm -rf "$work"
[ "$fail" = 0 ] && echo "install-test: all passed"
exit "$fail"
