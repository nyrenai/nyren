#!/usr/bin/env bash
# First-boot test of an image from image.sh under QEMU/KVM: a cloud-init seed adds a test user,
# then over ssh check nyrend is active and its hooks attached.
# usage: [NYREN_LLAMA=0] packaging/image-test.sh dist/image/<name>.qcow2
set -euo pipefail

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

sudo qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -nographic \
  -drive file="$work/disk.qcow2",if=virtio -drive file="$work/seed.img",if=virtio,format=raw \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 \
  > "$work/console.log" 2>&1 &
qemu_pid=$!

ssh_vm() { ssh -q -i "$work/key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 tester@127.0.0.1 "$@"; }
for _ in $(seq 60); do ssh_vm true 2>/dev/null && break; sleep 5; done

ssh_vm 'set -x; cloud-init status --wait; cat /proc/cmdline; cat /sys/kernel/security/lsm; echo; cat /etc/machine-id;
  ls -l /var/lib/nyren; sleep 5; systemctl is-active nyrend; sudo journalctl -b -u nyrend --no-pager | grep -E "systemd\\[|nyrend: " | head -n 60' | tee "$work/result.txt"
grep -qx active "$work/result.txt"
grep -q attached "$work/result.txt"
# An image built with NYREN_LLAMA=0 has no model runtime; any other must load its model.
if [ "${NYREN_LLAMA:-1}" = 0 ]; then
  grep -q "built without the llama feature" "$work/result.txt"
else
  grep -q "nyrend: model .* loaded" "$work/result.txt"
fi
echo "image-test: first boot OK"
