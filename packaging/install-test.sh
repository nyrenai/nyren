#!/usr/bin/env bash
# shellcheck disable=SC2034 # out, code and default_model are read by the checks through eval
# Tests of install.sh. It writes to /etc, /usr/local/bin and /var/lib, so it runs only as root in a
# throwaway container; systemctl, curl, pgrep and update-grub are stubs that log their arguments.
# usage: docker run --rm -e NYREN_INSTALL_TEST=1 -v "$PWD:/src:ro" ubuntu:24.04 bash /src/packaging/install-test.sh
set -euo pipefail

[ "${NYREN_INSTALL_TEST:-}" = 1 ] && [ "$(id -u)" = 0 ] || {
  echo "install-test.sh: run as root in a throwaway container with NYREN_INSTALL_TEST=1 (see the usage line)" >&2
  exit 2
}

src=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
pkg=$work/packaging
stubs=$work/stubs
log=$work/log
mkdir -p "$pkg" "$stubs"
cp -r "$src/install.sh" "$src/nyrend.env.in" "$src/nyrend.service" "$src/nyren.slice" "$src/profiles" "$pkg/"
printf '#!/bin/sh\necho nyrend\n' > "$pkg/nyrend"
echo local-model > "$work/local.gguf"
default_model=$(sed -n 's/^default_model=//p' "$src/install.sh")
default_name=${default_model##*/}
# The curl stub writes the URL, so the default model's checksum becomes that of the URL.
sed -i "s/^default_model_sha256=.*/default_model_sha256=$(printf '%s\n' "$default_model" | sha256sum | cut -d' ' -f1)/" "$pkg/install.sh"

stub() { printf '#!/bin/sh\n%s\n' "$2" > "$stubs/$1"; chmod +x "$stubs/$1"; }
stub pgrep 'exit 1'
stub update-grub 'echo "update-grub $*" >> "$LOG"'
stub systemctl '[ "$1 $2" = "cat ascii-agent.service" ] && { [ -n "${STUB_BOAT:-}" ]; exit; }; echo "systemctl $*" >> "$LOG"'
# curl -fsSL -o <file> <url>: the file gets the URL as its content.
stub curl 'echo "curl $*" >> "$LOG"; printf "%s\n" "$4" > "$3"'

fail=0
ok() { echo "ok - $1"; }
not_ok() { echo "not ok - $1"; fail=1; }
check() { if eval "$2"; then ok "$1"; else not_ok "$1"; fi; }

clean() {
  rm -rf /etc/nyren /var/lib/nyren /usr/local/bin/nyrend /etc/systemd/system/nyrend.service /etc/systemd/system/nyren.slice
  mkdir -p /etc/systemd/system /usr/local/bin
}

# run [ENV=value ...] -- [install.sh arguments]; output in $out, exit code in $code.
run() {
  local env=()
  while [ "$1" != -- ]; do env+=("$1"); shift; done
  shift
  : > "$log"
  code=0
  out=$(env PATH="$stubs:$PATH" LOG="$log" NYREN_NO_START=1 "${env[@]}" bash "$pkg/install.sh" "$@" 2>&1) || code=$?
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
run --
check "no boat agent: exit 0" '[ "$code" = 0 ]'
check "no boat agent: strict is the default" '[ "$(installed_profile)" = strict ]'
check "no tailscale step" '! grep -qi tailscale <<< "$out"'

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

model_env() { sed -n 's/^NYREN_MODEL=//p' /etc/nyren/nyrend.env; }

clean
run --
check "first install: downloads the default model" 'grep -qF "curl -fsSL -o /var/lib/nyren/$default_name.part $default_model" "$log"'
check "first install: model keeps its file name" '[ "$(cat "/var/lib/nyren/$default_name")" = "$default_model" ]'
check "first install: NYREN_MODEL points at it" '[ "$(model_env)" = "/var/lib/nyren/$default_name" ]'
check "first install: no other model file" '[ "$(ls /var/lib/nyren)" = "$default_name" ]'
run --
check "re-run without a model: no download" '! grep -q "^curl" "$log"'
run -- https://example.com/nyren-1-Q4_K_M.gguf?download=true
check "re-run with another model URL: downloads it" 'grep -qF "https://example.com/nyren-1-Q4_K_M.gguf?download=true" "$log"'
check "re-run with another model URL: installed under its own name" '[ "$(model_env)" = /var/lib/nyren/nyren-1-Q4_K_M.gguf ] && [ -s /var/lib/nyren/nyren-1-Q4_K_M.gguf ]'
check "re-run with another model URL: the old model is removed" '[ "$(ls /var/lib/nyren)" = nyren-1-Q4_K_M.gguf ]'
run --
check "re-run without a model keeps the replaced one" '[ "$(model_env)" = /var/lib/nyren/nyren-1-Q4_K_M.gguf ] && ! grep -q "^curl" "$log"'
run -- "$work/local.gguf"
check "re-run with a local model: replaces the model" '[ "$(model_env)" = /var/lib/nyren/local.gguf ] && [ "$(cat /var/lib/nyren/local.gguf)" = local-model ] && [ "$(ls /var/lib/nyren)" = local.gguf ]'
run -- --model-sha256 "$(sha256sum "$work/local.gguf" | cut -d' ' -f1)" "$work/local.gguf"
check "matching --model-sha256: installs" '[ "$code" = 0 ] && [ "$(model_env)" = /var/lib/nyren/local.gguf ]'
run -- --model-sha256 0000000000000000000000000000000000000000000000000000000000000000 https://example.com/bad.gguf
check "wrong --model-sha256: fails" '[ "$code" != 0 ] && grep -q "does not match sha256" <<< "$out"'
check "wrong --model-sha256: keeps the installed model" '[ "$(model_env)" = /var/lib/nyren/local.gguf ] && [ "$(ls /var/lib/nyren)" = local.gguf ]'

clean
mkdir -p /etc/nyren /var/lib/nyren
echo old-granite > /var/lib/nyren/model.gguf
printf 'NYREN_CONTROL_PLANE=wss://control-plane.nyren.ai/v1/uplink\nNYREN_MODEL=/var/lib/nyren/model.gguf\nNYREND_ARGS=\n' > /etc/nyren/nyrend.env
run --
check "host from an older release: re-run keeps model.gguf" '[ "$(model_env)" = /var/lib/nyren/model.gguf ] && [ "$(cat /var/lib/nyren/model.gguf)" = old-granite ] && ! grep -q "^curl" "$log"'

clean
sed -i "s/^default_model_sha256=.*/default_model_sha256=$(printf 0%.0s $(seq 64))/" "$pkg/install.sh"
run --
check "default model with a wrong checksum: fails, nothing left" '[ "$code" != 0 ] && [ -z "$(ls /var/lib/nyren)" ]'
cp "$src/install.sh" "$pkg/install.sh"
sed -i "s/^default_model_sha256=.*/default_model_sha256=$(printf '%s\n' "$default_model" | sha256sum | cut -d' ' -f1)/" "$pkg/install.sh"

clean
mkdir -p /etc/nyren
printf 'NYREN_CONTROL_PLANE=old:1\nNYREN_GATEWAY=old:1\nNYREN_MODEL=/var/lib/nyren/model.gguf\nNYREND_ARGS= --dry-run\n' > /etc/nyren/nyrend.env
run -- "$work/local.gguf" wss://cp.example.com/v1/uplink
check "control plane: set" 'grep -qx "NYREN_CONTROL_PLANE=wss://cp.example.com/v1/uplink" /etc/nyren/nyrend.env'
check "control plane: old NYREN_GATEWAY line removed" '! grep -q "^NYREN_GATEWAY=" /etc/nyren/nyrend.env'
check "control plane: --dry-run dropped" 'grep -qx "NYREND_ARGS=" /etc/nyren/nyrend.env'

clean
run -- --licence abc_123
check "licence: written 0600" '[ "$(stat -c %a /etc/nyren/licence.env)" = 600 ] && grep -qx NYREN_LICENCE_KEY=abc_123 /etc/nyren/licence.env'
check "fresh env file has no NYREN_GATEWAY" '! grep -q NYREN_GATEWAY /etc/nyren/nyrend.env'

rm -rf "$work"
[ "$fail" = 0 ] && echo "install-test: all passed"
exit "$fail"
