#!/usr/bin/env bash
# Build an Ubuntu 24.04 amd64 cloud image with nyrend baked in, from the stock Ubuntu cloud image.
# Run on an x86_64 Ubuntu 24.04 host with sudo. Output: dist/image/ (qcow2, SHA256SUMS, latest.json).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
git_sha=${GIT_SHA:-$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)}
base_url=${BASE_IMAGE_URL:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}
# The default model is install.sh's; MODEL_URL (and MODEL_SHA256 to check it) picks another.
model_url=${MODEL_URL:-$(sed -n 's/^default_model=//p' "$root/packaging/install.sh")}
model_sha256=${MODEL_SHA256:-}
[ -n "${MODEL_URL:-}" ] || model_sha256=$(sed -n 's/^default_model_sha256=//p' "$root/packaging/install.sh")
[ -n "$model_url" ] && { [ -n "${MODEL_URL:-}" ] || [ -n "$model_sha256" ]; } || { echo "image.sh: no default model or checksum in install.sh" >&2; exit 1; }
model_name=${model_url%%[?#]*}
model_name=$(printf '%s' "${model_name##*/}" | tr -c 'A-Za-z0-9._-' _)
case "$model_name" in ''|.*) model_name=model.gguf ;; esac
# The model's licence files sit beside the model in its Hugging Face repo at the same pinned commit.
model_docs=${model_url%/*}
model_licences="LICENSE NOTICE LICENSE-BASE-APACHE-2.0"
lsm=lockdown,capability,landlock,yama,apparmor,bpf
name=nyren-ubuntu-24.04-amd64

if ! command -v virt-customize >/dev/null || ! command -v qemu-img >/dev/null; then
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libguestfs-tools qemu-utils
fi

NYREN_LLAMA=${NYREN_LLAMA:-1} "$root/packaging/build.sh"

cache=$root/dist/cache
out=$root/dist/image
stage=$root/dist/image-stage
mkdir -p "$cache" "$out"
rm -rf "$stage" && mkdir -p "$stage"

[ -s "$cache/base.img" ] || { curl -fsSL -o "$cache/base.img.part" "$base_url"; mv "$cache/base.img.part" "$cache/base.img"; }
model_cache=$cache/model-$(printf '%s' "$model_url" | sha256sum | cut -c1-16)
mkdir -p "$model_cache"
if [ ! -s "$model_cache/$model_name" ]; then
  curl -fsSL -o "$model_cache/$model_name.part" "$model_url"
  [ -z "$model_sha256" ] || echo "$model_sha256  $model_cache/$model_name.part" | sha256sum -c --quiet
  mv "$model_cache/$model_name.part" "$model_cache/$model_name"
fi
[ -z "$model_sha256" ] || echo "$model_sha256  $model_cache/$model_name" | sha256sum -c --quiet
# The model's own licence text (Nyren Community Licence for Nyren-1, plus NOTICE and the base-model
# Apache licence), cached beside the model and written only once complete. Best-effort: a custom
# MODEL_URL whose repo has no such file simply ships without it.
for f in $model_licences; do
  [ -s "$model_cache/$f" ] && continue
  if curl -fsSL -o "$model_cache/$f.part" "$model_docs/$f"; then
    mv "$model_cache/$f.part" "$model_cache/$f"
  else
    rm -f "$model_cache/$f.part"
    echo "image.sh: note: $model_docs/$f not available, skipping" >&2
  fi
done

cp -R "$root/dist/nyrend" "$root/dist/nyrend.service" "$root/dist/nyren.slice" "$root/dist/nyrend.env.in" "$root/dist/install.sh" "$root/dist/uninstall.sh" "$root/dist/profiles" "$stage/"
mkdir "$stage/model"
cp "$model_cache/$model_name" "$stage/model/$model_name"
for f in $model_licences; do
  if [ -s "$model_cache/$f" ]; then cp "$model_cache/$f" "$stage/$f.nyren-1"; fi
done
echo "GRUB_CMDLINE_LINUX_DEFAULT=\"\$GRUB_CMDLINE_LINUX_DEFAULT lsm=$lsm\"" > "$stage/99-nyren-lsm.cfg"

work=$out/$name.qcow2
rm -f "$work"
qemu-img convert -O qcow2 "$cache/base.img" "$work"
qemu-img resize "$work" 4G

# Ubuntu ships /boot/vmlinuz-* root-only; libguestfs needs to read it for its appliance.
sudo LIBGUESTFS_BACKEND=direct virt-customize -a "$work" --no-network \
  --copy-in "$stage:/tmp" \
  --run-command 'growpart /dev/sda 1 && resize2fs /dev/sda1' \
  --run-command "NYREN_NO_START=1 /tmp/image-stage/install.sh --skip-preflight --profile strict /tmp/image-stage/model/$model_name" \
  --run-command 'for f in /tmp/image-stage/*.nyren-1; do if [ -e "$f" ]; then install -m 0644 "$f" /var/lib/nyren/ || exit 1; fi; done' \
  --run-command 'install -m 0644 /tmp/image-stage/99-nyren-lsm.cfg /etc/default/grub.d/99-nyren-lsm.cfg && update-grub' \
  --run-command 'rm -rf /tmp/image-stage' \
  --run-command 'truncate -s 0 /etc/machine-id && rm -f /var/lib/dbus/machine-id' \
  --no-logfile
sudo chown "$(id -u):$(id -g)" "$work"

qemu-img convert -c -O qcow2 "$work" "$work.tmp" && mv "$work.tmp" "$work"

cd "$out"
sha256sum "$name.qcow2" > SHA256SUMS
cat > latest.json <<EOF
{
  "file": "$name.qcow2",
  "sha256": "$(cut -d' ' -f1 SHA256SUMS)",
  "size": $(stat -c %s "$name.qcow2"),
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "git_sha": "$git_sha",
  "base_image": "$base_url",
  "base_sha256": "$(sha256sum "$cache/base.img" | cut -d' ' -f1)"
}
EOF
cat SHA256SUMS latest.json
