#!/usr/bin/env bash
# First-boot test of an image from image.sh under QEMU/KVM: a cloud-init seed adds a test user,
# then over ssh check nyrend is active and its hooks attached.
# usage: [NYREN_LLAMA=0] packaging/image-test.sh dist/image/<name>.qcow2
#        packaging/image-test.sh --self-test   (checks the model-line matcher only, no VM)
# The daemon lines read from this boot's run of nyrend (stderr, "run: " added here): "nyrend: version",
# "nyrend: profile", "nyrend: enforce=", "nyrend: attached ... lsm/task_kill", and the model line
# from model_loaded_line in crates/nyrend/src/pipeline.rs (or "built without the llama feature").
set -euo pipefail

re_escape() { printf '%s' "$1" | sed 's/[][\\.*^$+?(){}|/]/\\&/g'; }
# The model line: the model's own file name, "loaded in <ms> ms" and the threshold, last; fields
# the daemon adds after the name, such as its size, in parentheses.
model_line_re() {
  printf '^run: nyrend: model %s( \\([^()]*\\))* loaded in [0-9]+ ms, threshold %s$' \
    "$(re_escape "$1")" "$(re_escape "$2")"
}

if [ "${1:-}" = --self-test ]; then
  m=nyren-1-Q4_K_M.gguf
  re=$(model_line_re "$m" 0.967)
  fail=0
  check() {
    if grep -qE "$re" <<<"$2"; then got=accept; else got=reject; fi
    [ "$got" = "$1" ] || { echo "image-test --self-test: should $1: $2" >&2; fail=1; }
  }
  check accept "run: nyrend: model $m loaded in 1515 ms, threshold 0.967"
  check accept "run: nyrend: model $m (505 MiB) loaded in 1515 ms, threshold 0.967"
  check accept "run: nyrend: model $m (505 MiB) (q4) loaded in 1515 ms, threshold 0.967"
  check reject "run: nyrend: model $m (505 MiB) loaded in 1515 ms, threshold 0.95"
  check reject "run: nyrend: model $m (505 MiB) loaded in 1515 ms, threshold 0.8"
  check reject "run: nyrend: model $m loaded in 1515 ms, threshold 0.967, failed"
  check reject "run: nyrend: model $m loaded in 1515 ms"
  check reject "run: nyrend: model $m loaded in 1515 ms, threshold 0.95, threshold 0.967"
  check reject "run: nyrend: model $m loaded in 1515 ms, threshold 0.967 (fallback)"
  check reject "run: nyrend: model $m loaded in  ms, threshold 0.967"
  check reject "run: nyrend: model $m failed loaded in 1515 ms, threshold 0.967"
  check reject "run: nyrend: model x$m loaded in 1515 ms, threshold 0.967"
  check reject "run: nyrend: model $m.part loaded in 1515 ms, threshold 0.967"
  check reject "run: nyrend: model nyren-1X Q4_K_M.gguf loaded in 1515 ms, threshold 0.967"
  check reject "run: nyrend: model other.gguf loaded in 1515 ms, threshold 0.967"
  check reject "run: nyrend: load model /var/lib/nyren/models/$m: llama: failed to load"
  check reject "run: nyrend: built without the llama feature, ignoring model /var/lib/nyren/models/$m"
  check reject "nyrend: model $m loaded in 1515 ms, threshold 0.9"
  [ "$fail" = 0 ] && echo "image-test --self-test: OK"
  exit "$fail"
fi

image=$(readlink -f "$1")
work=$(mktemp -d)
trap 'kill "${qemu_pid:-}" 2>/dev/null || true; rm -rf "$work"' EXIT

if ! command -v cloud-localds >/dev/null || ! command -v qemu-system-x86_64 >/dev/null; then
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cloud-image-utils qemu-system-x86 qemu-utils
fi

ssh-keygen -q -t ed25519 -N '' -f "$work/key"
cat > "$work/user-data" <<EOF
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "$work/key.pub")
EOF
cloud-localds "$work/seed.img" "$work/user-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$work/disk.qcow2"

# The console log is the test user's file, written by its own shell.
# shellcheck disable=SC2024
sudo qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -nographic \
  -drive file="$work/disk.qcow2",if=virtio -drive file="$work/seed.img",if=virtio,format=raw \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 \
  > "$work/console.log" 2>&1 &
qemu_pid=$!

ssh_vm() { ssh -q -i "$work/key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 tester@127.0.0.1 "$@"; }
for _ in $(seq 60); do ssh_vm true 2>/dev/null && break; sleep 5; done

ssh_vm 'set -x; cloud-init status --wait; echo "cloud-init rc=$?"; cat /proc/cmdline; cat /sys/kernel/security/lsm; echo;
  cat /etc/machine-id; ls -l /var/lib/nyren; grep "^NYREND_ARGS=" /etc/nyren/nyrend.env; sleep 5; systemctl is-active nyrend;
  id=$(systemctl show -p InvocationID --value nyrend); sudo journalctl -b -u nyrend --no-pager | grep -E "systemd\\[|nyrend: " | head -n 60;
  echo "== this run of nyrend"; sudo journalctl -b "_SYSTEMD_INVOCATION_ID=$id" --no-pager -o cat | grep -E "^nyrend: " | sed "s/^/run: /";
  [ "$(systemctl show -p InvocationID --value nyrend)" = "$id" ] && echo "same run"' | tee "$work/result.txt"
# What the image promises: the daemon of this tree, the strict profile, the bpf LSM active, self-protection off
# (as install.sh without --self-protect), its hooks attached, and the default model under its own file name.
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n1)
model_url=${MODEL_URL:-$(sed -n 's/^default_model=//p' "$root/packaging/install.sh")}
# The file name install.sh gives the model.
model_name=${model_url%%[?#]*}
model_name=$(printf '%s' "${model_name##*/}" | tr -c 'A-Za-z0-9._-' _)
case "$model_name" in ''|.*) model_name=model.gguf ;; *.gguf) ;; *) model_name=$model_name.gguf ;; esac
# nyrend picks the threshold from the model's file name (decide::model_threshold): 0.967 for a name
# starting with nyren-1, 0.9 for any other. Default the expectation the same way so a custom MODEL_URL
# image matches without an override; EXPECT_THRESHOLD forces one.
case "$model_name" in nyren-1*) model_threshold=0.967 ;; *) model_threshold=0.9 ;; esac
threshold=${EXPECT_THRESHOLD:-$model_threshold}
[[ $threshold =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "image-test: EXPECT_THRESHOLD must be a number, got '$threshold'" >&2; exit 1; }
expect() { grep -qE "$1" "$work/result.txt" || { echo "image-test: expected $2" >&2; exit 1; }; }
expect '^cloud-init rc=0$' "cloud-init to finish without errors"
expect '^active$' "nyrend active"
expect '^same run$' "nyrend to stay up through its start"
expect '^[a-z,]*(^|,)bpf(,|$)' "bpf in the active LSM list"
expect "^run: nyrend: version ${version//./\\.}\$" "nyrend $version"
expect '^run: nyrend: profile strict ' "the strict profile"
expect '^NYREND_ARGS=$' "empty NYREND_ARGS (no --enforce)"
expect '^run: nyrend: enforce=false$' "self-protection off"
expect '^run: nyrend: attached .*lsm/task_kill' "the hooks attached"
# An image built with NYREN_LLAMA=0 has no model runtime; any other must load its model.
if [ "${NYREN_LLAMA:-1}" = 0 ]; then
  expect "^run: nyrend: .*built without the llama feature" "no model runtime"
else
  expect "$(model_line_re "$model_name" "$threshold")" "model $model_name at threshold $threshold"
fi
echo "image-test: first boot OK"
