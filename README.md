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

## How it runs

- **Decisions.** Rules freeze first, then the local model judges everything else (`rules-then-model`, the default). `rules-only`, `advisory` and `model-only` are set with `decision_mode` in `/etc/nyren/profile.toml`. Host guards freeze in every mode.
- **Model.** One GGUF model on the CPU through llama.cpp; the default is [IBM Granite 4.0 350M](https://huggingface.co/ibm-granite/granite-4.0-350m-GGUF). If it does not load, rules and guards keep running.
- **Profiles.** `strict` (the default), `boat` and `rules-only-wide`, in [`packaging/profiles`](packaging/profiles).
- **Self-protection.** `--self-protect` makes the kernel refuse attempts to kill, trace or tamper with nyrend (BPF-LSM, active after a reboot). Kill switch: `touch /run/nyren/disable-enforce`.
- **What leaves the VM.** The raw kernel event stream stays on the VM. nyrend only dials out, and sends heartbeats, incident reports (processes, command lines, files, network addresses) and, for an open incident, the false-positive check and read-only evidence answers. `fp_check = "off"` and `[evidence] access = "off"` turn the last two off.
- **Licence.** A host keeps detecting and freezing for at least 72 hours without a valid licence answer; `--no-licence-gate` removes the dependency for self-hosted setups.
- **Uninstall.** `sudo /usr/local/lib/nyren/uninstall.sh` releases everything held, then removes nyrend.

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
