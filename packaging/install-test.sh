#!/usr/bin/env bash
# shellcheck disable=SC2034 # out, code and default_model are read by the checks through eval
# Tests of install.sh. It writes to /etc, /usr/local/bin and /var/lib, so it runs only as root in a
# throwaway container; systemctl, curl, pgrep and update-grub are stubs that log their arguments.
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
cp -r "$src/install.sh" "$src/nyrend.env.in" "$src/nyrend.service" "$src/nyren.slice" "$src/profiles" "$pkg/"
printf '#!/bin/sh\necho nyrend\n' > "$pkg/nyrend"
echo GGUFlocal > "$work/local.gguf"
echo GGUFspaced > "$work/nyren-1 preview.gguf"
default_model=$(sed -n 's/^default_model=//p' "$src/install.sh")
default_name=${default_model##*/}
# The curl stub writes GGUF and the URL, so the default model's checksum becomes that of those.
stub_sha=$(printf 'GGUF%s\n' "$default_model" | sha256sum | cut -d' ' -f1)
sed -i "s/^default_model_sha256=.*/default_model_sha256=$stub_sha/" "$pkg/install.sh"

stub() { printf '#!/bin/sh\n%s\n' "$2" > "$stubs/$1"; chmod +x "$stubs/$1"; }
stub pgrep '[ -n "${STUB_RUNNING:-}" ]'
stub update-grub 'echo "update-grub $*" >> "$LOG"'
stub systemctl '[ "$1 $2" = "cat ascii-agent.service" ] && { [ -n "${STUB_BOAT:-}" ]; exit; }; echo "systemctl $*" >> "$LOG"'
# curl -fsSL -o <file> <url>: the file gets GGUF and the URL as its content, or an HTML page for a URL with "login".
stub curl 'echo "curl $*" >> "$LOG"; case "$4" in *login*) echo "<html>" > "$3" ;; *) printf "GGUF%s\n" "$4" > "$3" ;; esac'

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

for args in "--profile" "--licence" "--model-sha256" "--model-sha256 abc" "--bogus" "--profile=boat" "x.gguf --self-protect" "a b c" "--profile ../profiles/strict"; do
  clean
  # shellcheck disable=SC2086 # split on purpose
  run -- $args
  check "bad arguments ($args): fail, install nothing" '[ "$code" != 0 ] && [ ! -e /usr/local/bin/nyrend ]'
done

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

rm -rf "$work"
[ "$fail" = 0 ] && echo "install-test: all passed"
exit "$fail"
