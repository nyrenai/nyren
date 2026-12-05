#!/usr/bin/env bash
# Install nyrend on Ubuntu 24.04 and start it. Idempotent.
# usage: sudo ./install.sh [--profile strict|boat|rules-only-wide] [--self-protect] [--licence <key>] [model path or URL] [control plane host:port | wss://host/path]
# --licence (or --license) writes the key to /etc/nyren/licence.env (0600); a re-run without it keeps that file.
# The profile (packaging/profiles/<name>.toml) says what this host runs on purpose; default strict,
# or boat on a Boat sandbox (ascii-agent.service).
# --self-protect turns on BPF-LSM self-protection (--enforce) and adds bpf to the kernel's LSM list.
# The model defaults to Granite 4.0 350M Q4_K_M, downloaded from the vendor when no model is installed yet.
# A model given here always replaces the installed one.
# Set NYREN_NO_START=1 to enable the unit without starting it (image builds).
set -euo pipefail

[ "$(id -u)" = 0 ] || exec sudo NYREN_NO_START="${NYREN_NO_START:-}" "$0" "$@"

here=$(cd "$(dirname "$0")" && pwd)
die() { echo "install.sh: $*" >&2; exit 1; }
profile=strict
profile_given=
self_protect=
licence=
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) [ $# -ge 2 ] || die "--profile needs a name"; profile=$2; profile_given=1; shift 2 ;;
    --self-protect) self_protect=1; shift ;;
    --licence|--license) [ $# -ge 2 ] || die "$1 needs a key"; licence=$2; shift 2 ;;
    -?*) die "unknown option $1" ;;
    *) break ;;
  esac
done
[ $# -le 2 ] || die "too many arguments: options go before the model and the control plane"
for arg in "$@"; do
  case "$arg" in -?*) die "options go before the model and the control plane: $arg" ;; esac
done
default_model=https://huggingface.co/ibm-granite/granite-4.0-350m-GGUF/resolve/main/granite-4.0-350m-Q4_K_M.gguf
model=${1:-}
control_plane=${2:-}

if [ -z "$profile_given" ] && systemctl cat ascii-agent.service >/dev/null 2>&1; then
  profile=boat
  echo "Boat agent detected and no --profile given: using the boat profile (--profile <name> picks another)."
fi
case "$profile" in ''|*/*) die "unknown profile '$profile'" ;; esac
[ -f "$here/profiles/$profile.toml" ] || die "unknown profile '$profile': $here/profiles/$profile.toml does not exist"

# A running nyrend freezes whoever writes its files and, with --enforce, refuses the stop signal,
# unless the kill switch is set; it reports the switch. Set from here until the restart.
switch=
if pgrep -x nyrend >/dev/null && [ ! -e /run/nyren/disable-enforce ]; then
  trap '[ -z "$switch" ] || rm -f /run/nyren/disable-enforce' EXIT
  install -d /run/nyren && touch /run/nyren/disable-enforce && switch=1 && sleep 2
fi
install -d -m 0755 /etc/nyren /var/lib/nyren
if [ -n "$licence" ]; then
  (umask 077; printf 'NYREN_LICENCE_KEY=%s\n' "$licence" > /etc/nyren/licence.env)
  chown root:root /etc/nyren/licence.env
  chmod 0600 /etc/nyren/licence.env
fi
install -m 0755 "$here/nyrend" /usr/local/bin/nyrend
install -m 0644 "$here/profiles/$profile.toml" /etc/nyren/profile.toml

if [ -z "$model" ] && [ ! -s /var/lib/nyren/model.gguf ]; then
  model=$default_model
fi
case "$model" in
  '') ;;
  http://*|https://*)
    curl -fsSL -o /var/lib/nyren/model.gguf.part "$model"
    if [ "$(head -c 4 /var/lib/nyren/model.gguf.part)" != GGUF ]; then
      rm -f /var/lib/nyren/model.gguf.part
      echo "install.sh: $model is not a GGUF file, model not replaced" >&2
      exit 1
    fi
    mv /var/lib/nyren/model.gguf.part /var/lib/nyren/model.gguf
    ;;
  *) install -m 0644 "$model" /var/lib/nyren/model.gguf ;;
esac

[ -f /etc/nyren/nyrend.env ] || install -m 0644 "$here/nyrend.env.in" /etc/nyren/nyrend.env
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
  echo 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT lsm=lockdown,capability,landlock,yama,apparmor,bpf"' > /etc/default/grub.d/99-nyren-lsm.cfg
  update-grub
  grep -q '^NYREND_ARGS=.*--enforce' /etc/nyren/nyrend.env || sed -i '/^NYREND_ARGS=/s/$/ --enforce/' /etc/nyren/nyrend.env
  if grep -qw bpf /sys/kernel/security/lsm; then
    echo "install.sh: self-protection on (bpf LSM active). Kill switch: touch /run/nyren/disable-enforce"
  else
    echo "install.sh: self-protection set; reboot needed before it is active (bpf is not in the LSM list yet). Kill switch: touch /run/nyren/disable-enforce"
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
systemctl --no-pager --lines=0 status nyrend
