<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup/nyren-lockup-white.svg">
    <img src="assets/brand/lockup/nyren-lockup-black.svg" alt="nyren" height="40">
  </picture>
</p>

<p align="center">
  Keep any VM and anything running on it secure, effortlessly.<br>
  <a href="https://nyren.ai">nyren.ai</a> · <a href="https://docs.nyren.ai">docs</a>
</p>

nyren is self-healing security for any Linux VM. This repository is the daemon: it runs on each machine, watches the kernel with an eBPF sensor, and its rules plus a local model freeze an intrusion the moment they see one, touching only what the attacker touched.

**Nyren-1** is our own detection model: 0.8B parameters, distilled from a large teacher and built to judge kernel activity on the VM's own CPU, with no GPU. [Nyren-1 on Hugging Face](https://huggingface.co/nyren/nyren-1)

**The nyren platform** is the hosted side at [nyren.ai](https://nyren.ai): one console for every VM, and AI agents that find the cause of a frozen intrusion, write the fix and open a pull request that a person reviews and merges.

Ships and is tested on Ubuntu 24.04 (x86_64), as an image or an install script.

## Install

Ubuntu 24.04 on x86_64, with a licence key from [app.nyren.ai](https://app.nyren.ai/billing):

```sh
curl -fsSL https://nyren.ai/install.sh | NYREN_LICENCE_KEY=<key> sh
```

This installs the release the installer is pinned to (`NYREN_RELEASE=<tag>` picks another) with the `strict` profile (`boat` on a Boat sandbox), the default model and nyren's control plane. Arguments go to `packaging/install.sh` of that release: `… | NYREN_LICENCE_KEY=<key> sh -s -- --profile boat`.

By hand, from a [release](https://github.com/nyrenai/nyren/releases) (`<tag>` is its tag; the installer, unit and profiles come from the same tag as the binary):

```sh
(
  set -e
  git clone --branch <tag> https://github.com/nyrenai/nyren.git
  cd nyren/packaging
  r=https://github.com/nyrenai/nyren/releases/download/<tag>
  curl -fsSLO $r/nyrend
  curl -fsSLO $r/SHA256SUMS
  sha256sum -c SHA256SUMS
  chmod +x nyrend
  sudo ./install.sh --profile strict --licence <key>
)
```

`install.sh` copies nyrend to `/usr/local/bin`, writes `/etc/nyren/` (the profile, `nyrend.env`, the licence key in `licence.env`, mode 0600), installs the model under `/var/lib/nyren` and enables `nyrend.service`. A model and a control plane can follow as arguments: `sudo ./install.sh [--model-sha256 <hex>] <model path or URL> <host:port | wss://host/path>`. A model given this way replaces the installed one; without one, a re-run keeps it. A re-run also installs the profile again and removes `--dry-run` from `NYREND_ARGS`. `/etc/nyren/nyrend.env` defaults to `NYREN_CONTROL_PLANE=wss://control-plane.nyren.ai/v1/uplink`; set another address and `systemctl restart nyrend` to report elsewhere.

`journalctl -u nyrend` shows the profile loaded, the model and its threshold, and the hooks attached. [`packaging/image.sh`](packaging/image.sh) builds an Ubuntu 24.04 cloud image with nyrend and the default model installed.

Before it writes anything, `install.sh` checks that the host can run nyrend (BTF present, kernel 5.8 or later, not inside a container; with `--self-protect`, that grub can take the LSM list) and, if a pre-`v0.1.4` daemon is holding processes, stops and names them so the console can resolve them first — a daemon that old keeps no held state across a restart, so restarting it would strand its holds. `--check` runs only those checks and writes nothing; `--force` restarts regardless; `--skip-preflight` is for image builds, where the running kernel is not the target's. A `v0.1.4`+ daemon persists its holds (`/var/lib/nyren/held.state`) and re-adopts them after a restart, so the check is skipped.

## Self-protection

`--self-protect` turns on BPF-LSM self-protection: it adds `--enforce` to `NYREND_ARGS` and `bpf` to the kernel's LSM list (a reboot activates the LSM change). While enforcing, nyrend freezes any process that writes its protected files, and the BPF-LSM hooks make the kernel refuse other processes' attempts to signal, `ptrace`, or tamper (via BPF) with nyrend, so an attacker cannot quietly kill or detach it; systemd (pid 1) is still allowed to stop the service, so `systemctl stop nyrend` works. The kill switch is `touch /run/nyren/disable-enforce`; the unit creates `/run/nyren`, so it works once nyrend has started, with or without a control plane. Without `--self-protect`, nyrend still detects and freezes but does not protect itself.

## Uninstall

`uninstall.sh` removes nyrend. It is placed at `/usr/local/lib/nyren/uninstall.sh` during install, in the same step as the binary, so an air-gapped host can tear down offline. It stops the unit first, then thaws every process the daemon is holding (`nyrend --release-all` from the persisted state), then removes the binary and files — in that order, so a live daemon cannot re-freeze a thawed hold. It fails closed: if the unit cannot be confirmed stopped, a held process cannot be resumed, or the held state may be incomplete, it aborts and leaves the binary and state in place (`--force` overrides only once you have verified nothing is held).

## What leaves the VM

The raw kernel event stream stays on the VM; what leaves is scoped to incidents, as below. nyrend dials out to its control plane (over TLS for `wss://`, in plain text for `host:port`) and opens no inbound port. Every connection and message carries the machine ID (`/etc/machine-id`), and the licence key is sent with each connection (in the WebSocket upgrade, or in the licence check over TCP). nyrend sends:

- heartbeats (version, protection state, counters, the model's file name), per-second event counts with a prefilter score, and an hourly licence check (also with the licence gate off);
- incidents: what was flagged and why, the processes involved with their command lines, the files they touched and the network addresses they reached, and what was frozen;
- for the false-positive check after a freeze: the incident's event window and history, its processes, unit file and touched files, the host profile and, for a rule freeze, the rule's text;
- while an incident is open, answers to read-only evidence questions about it: file metadata and contents, processes and the incident's event history, limited to what the profile allows.

Command lines are sent as the sensor saw them; only the values of some secret-looking flags (`--password`, `--token`, …) are masked. File contents and evidence answers pass a compiled-in deny-list (secrets, credentials, the daemon's own state), and text matching known secret formats (private keys, common API tokens, URL passwords) is replaced; other secrets in that text are not recognised.

In the host profile, `fp_check = "off"` stops the false-positive check and `[evidence] access = "off"` stops the evidence answers (each question gets an `off` reply). Neither stops incident reports, which carry command lines, file paths and network addresses; with `access = "off"`, an enabled false-positive check still sends the event window, processes and host profile. `[fp_check] via = "gateway"` sends the false-positive check, with the licence key, to nyren's LLM gateway instead of the control plane. Without a control plane address nothing is sent. The protocol is in [`crates/nyren-proto`](crates/nyren-proto/README.md).

## Decision modes and profiles

`decision_mode` in `/etc/nyren/profile.toml`, `--decision-mode` in `NYREND_ARGS`, or `NYREN_DECISION_MODE` with the one-line installer:

- `rules-then-model` (default): host guards, the profile's freeze rules and its rule packs freeze at once; every other candidate goes to the local model, and a verdict at or above its threshold freezes.
- `rules-only`: no model is loaded; only rules and guards freeze.
- `advisory`: the model judges and reports; only rules and guards freeze.
- `model-only`: every candidate goes to the model.

The host guards (a write to `/etc/ld.so.preload`, the reverse-shell shape, daemon tamper) freeze in every mode. Rule packs (`rule_packs`, default `["base"]`) add named rules: `persistence`, `credential-access`, `download-exec`, `web-shell` ([`crates/nyren-detect`](crates/nyren-detect/README.md)). `--dry-run` in `NYREND_ARGS` reports without freezing.

The host profile names what the host runs on purpose, so it is not escalated; protected core units (sshd, systemd, the container runtime, nyrend) are not frozen on a model verdict. [`packaging/profiles`](packaging/profiles) holds `strict` (the default), `boat` (for Boat cloud sandboxes; `install.sh` picks it there on its own) and `rules-only-wide` (`rules-only` with every rule pack on). The one-line installer fetches `strict` and `boat`; install `rules-only-wide` by hand.

**The model.** nyrend runs one GGUF model on the CPU through llama.cpp (`NYREN_MODEL`). The default is [IBM Granite 4.0 350M Q4_K_M](https://huggingface.co/ibm-granite/granite-4.0-350m-GGUF) (Apache-2.0), downloaded from its publisher at a pinned commit and checked against its sha256; the weights are not in this repository. Other GGUF models that llama.cpp loads can be used, if their tokenizer gives the `malicious` and `benign` label words distinct first tokens. The default threshold comes from the model's file name, which the installer keeps: 0.967 for a name starting with `nyren-1`, 0.9 for any other; `--threshold` in `NYREND_ARGS` sets another. If the model is missing or does not load, nyrend logs an error and keeps running with rules and guards.

**Licence gate.** With a control plane, a host stops detecting and freezing and releases self-protection only after three consecutive invalid answers at least an hour apart (a valid answer starts the count again), and only once 72 hours have passed since its last valid answer (or its first start); what is already frozen stays frozen. `--no-licence-gate`, or `licence_gate = false` in the profile, turns the gate off for self-hosted setups: detection and freezing then never depend on the licence.

## Build from source

On an x86_64 Ubuntu or Debian host (the script installs what it needs with `apt-get` and rustup):

```sh
packaging/build.sh                  # nyrend with the kernel programs and the model runtime, into dist/
NYREN_LLAMA=0 packaging/build.sh    # static musl build without the model runtime
```

Releases are built the same way. Checks:

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

| Crate | What it is |
|---|---|
| [`nyrend`](crates/nyrend) | the daemon |
| [`nyren-ebpf`](crates/nyren-ebpf) | kernel programs (built with nightly and bpf-linker, outside the workspace) |
| [`nyren-common`](crates/nyren-common) | event layouts shared by the kernel programs and nyrend |
| [`nyren-detect`](crates/nyren-detect) | enriched events, windows, prefilter, rules, decisions and the model judge |
| [`contain`](crates/contain) | the freeze-first containment executor |
| [`nyren-evidence`](crates/nyren-evidence) | incident-scoped, read-only answers about the VM, and the incident trace store |
| [`nyren-proto`](crates/nyren-proto) | wire types for the link to the control plane |
| [`nyren-uplink`](crates/nyren-uplink) | the daemon's link to the control plane |

## Security

Report a vulnerability privately, as described in [SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE). The kernel programs in `crates/nyren-ebpf` and the code they share in `crates/nyren-common` are MIT OR GPL-2.0 ([LICENSES/](LICENSES)). Models are not part of this repository and come under their own licences.
