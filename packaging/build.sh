#!/usr/bin/env bash
# Build nyrend (eBPF object embedded) into dist/. Run from anywhere on an x86_64 Linux host.
# Default: with the SLM runtime (features bpf,llama), glibc, dynamic against stock Ubuntu 24.04 libs.
# NYREN_LLAMA=0: static musl build without the SLM runtime.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
if [ "${NYREN_LLAMA:-1}" = 1 ]; then
  target=x86_64-unknown-linux-gnu
  features=bpf,llama
else
  target=x86_64-unknown-linux-musl
  features=bpf
fi

if ! command -v rustup >/dev/null; then
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  export PATH="$HOME/.cargo/bin:$PATH"
fi
export CARGO_HOME=${CARGO_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v rustup)")")")}
export PATH="$CARGO_HOME/bin:$PATH"

if ! command -v musl-gcc >/dev/null || ! command -v cmake >/dev/null || ! command -v clang >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq build-essential musl-tools zstd cmake clang libclang-dev
fi
cd "$root"
rustup target add "$target"
# The kernel programs build with the nightly named in crates/nyren-ebpf/rust-toolchain.toml.
nightly=$(sed -n "s/^ *channel *= *[\"']\([^\"']*\)[\"'].*/\1/p" "$root/crates/nyren-ebpf/rust-toolchain.toml")
[ -n "$nightly" ] || { echo "build.sh: no channel in crates/nyren-ebpf/rust-toolchain.toml" >&2; exit 1; }
rustup toolchain install "$nightly" --profile minimal --component rust-src
bpf_linker=0.13.0
bpf_linker_sha256=0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410
# CI (and so every release) always builds with the pinned version; elsewhere an installed one is kept.
if ! command -v bpf-linker >/dev/null || { case "${CI:-}" in true|1) true ;; *) false ;; esac && [ "$(bpf-linker --version | awk '{print $2}')" != "$bpf_linker" ]; }; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL -o "$tmp/bpf-linker.tar.zst" "https://github.com/aya-rs/bpf-linker/releases/download/v$bpf_linker/bpf-linker-x86_64-unknown-linux-musl.tar.zst"
  echo "$bpf_linker_sha256  $tmp/bpf-linker.tar.zst" | sha256sum -c --quiet
  zstd -dc "$tmp/bpf-linker.tar.zst" | tar -x -C "$tmp"
  mkdir -p "$CARGO_HOME/bin"
  install -m 0755 "$tmp/bpf-linker" "$CARGO_HOME/bin/bpf-linker"
  rm -rf "$tmp"
elif [ "$(bpf-linker --version | awk '{print $2}')" != "$bpf_linker" ]; then
  echo "build.sh: using the installed $(bpf-linker --version); releases are built with bpf-linker $bpf_linker" >&2
fi
# nyrend's build script rebuilds the kernel programs when this changes.
NYREN_BPF_LINKER_VERSION=$(bpf-linker --version)
export NYREN_BPF_LINKER_VERSION

cargo build --release -p nyrend --features "$features" --target "$target"

mkdir -p dist
cp "target/$target/release/nyrend" dist/nyrend
# uninstall.sh ships in dist/ too, so install.sh can place a matching copy on the host for offline
# teardown (no network needed to fetch it later).
cp packaging/nyrend.service packaging/nyren.slice packaging/nyrend.env.in packaging/install.sh packaging/uninstall.sh dist/
cp -R packaging/profiles dist/
file dist/nyrend || true
