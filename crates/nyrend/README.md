# nyrend

The nyren daemon. Linux only, runs as root.

The default build does not touch eBPF. To build and embed the kernel programs from `crates/nyren-ebpf` (needs the nightly named in `crates/nyren-ebpf/rust-toolchain.toml` with `rust-src`, and `bpf-linker`; `packaging/build.sh` installs both):

```sh
cargo build --release -p nyrend --features bpf
sudo ./target/release/nyrend
```

Without the feature, pass a prebuilt object: `nyrend --obj path/to/nyren-ebpf`.

BPF-LSM enforcement is off unless `--enforce` is given, and stays off while `/run/nyren/disable-enforce` exists.

With `--enforce`, the daemon protects itself: other processes (root included) cannot signal it (except signal 0, and systemd stopping its unit), ptrace-attach to it or write its memory, no other process can detach or update the BPF links of its programs, and no other process can update, delete from or open its BPF maps. Create `/run/nyren/disable-enforce` to switch this off within a second; nyrend can then be stopped normally.

Detection loop: each sensor event is enriched from `/proc` and run through the `nyren-detect` candidate rules. What happens to a candidate is set by the decision mode (`decision_mode` in profile.toml, or `--decision-mode`, which wins):

- `rules-then-model` (default): the host profile's freeze rules, its enabled rule packs, the built-in guards (`/etc/ld.so.preload` writes, the reverse-shell shape) and the tamper rule freeze at once; the model's verdict follows on `contained`. Every other candidate goes to the model, on its own thread so the event loop keeps draining, with the host profile and the candidate rule (name, kind, score) as a prior in the prompt; candidates from known-bad rules are served first. At or over its threshold nyrend freezes the target (SIGSTOP or the unit's cgroup), sends `anomaly_detected`, then asks the model for a one-line summary and sends `contained`.
- `rules-only` (opt-in): the model is not loaded. Rules and guards freeze as above; nothing else is judged or frozen.
- `advisory` (opt-in): the model judges every candidate as above, but only rules and guards freeze. A candidate only the model calls malicious is reported (`anomaly_detected`, `frozen: false`, its `model_verdict` in the trace) and resumed if `--hold` paused it.
- `model-only` (opt-in): every candidate goes to the model, the host profile's freeze rules and rule packs included (they no longer freeze on their own); the model's verdict at or above the threshold freezes.

The host guards freeze at once in every mode, `model-only` included: a write to `/etc/ld.so.preload`, the reverse-shell shape and daemon tamper (`decide::HOST_GUARDS`). They protect the host and nyrend itself.

Rule packs (`rule_packs` in profile.toml, default `["base"]`) are opt-in groups of named rules that freeze like a profile freeze rule: `persistence`, `credential-access`, `download-exec`, `web-shell`; an unknown name fails to load the profile. For hosts that only need a few basic things secured, `packaging/profiles/rules-only-wide.toml` runs `rules-only` with every pack on. The rules are listed in the nyren-detect README.

False-positive check (`fp_check = "on"` by default when a control plane is set; `"off"` in profile.toml, or a `[fp_check]` table with `mode`, `attempts` (3), `budget_secs` (25), `timeout_secs` (8 per attempt), `rules` (`"on"`), `rule_min_confidence` (0.95), `rule_max_freezes` (3), `via` (`"control-plane"`, or `"gateway"`: ask the LLM gateway at `gateway`, default `https://gateway.nyren.ai`, `/v1/fp-check` with the licence key, with the same attempts and `attempt` numbering)): right after a freeze on the model path, unless it is `thawable: false` or a host guard (the human-only set), nyrend sends `fp_check` with the incident's context (window, its stored history, processes, unit file, touched files through the evidence deny-list and redaction) and waits up to 8 s on its own task. It thaws locally only when the control plane answers `approved` with `false_positive` at or above `fp_check_min_confidence` (default 0.9), the incident is still held, and nothing in the incident so far is a hard indicator: an outbound connection outside `expect_egress` (`ip`, `ip:port`, `:port`), a write to a persistence location outside `expect_persistence` (path prefixes), or tampering with nyrend. A target it thawed and that is frozen again within 10 minutes is not checked again. No answer within an attempt's timeout, the link down, or an answer with `error`: it sends the same `check_id` again after a short backoff, at once when the link comes back, up to `attempts` within `budget_secs`; then it stays frozen (`blocked: "no_answer"`). A refused or real verdict is final. The process stays frozen while it retries and nothing else waits on it.

Rule freezes are validated the same way (`fp_check.rules = "on"`, the default): a freeze by one of the host owner's `[[rules]]` sends `fp_check` with `incident.path = "rule"`, the rule's name and text, and thaws only on a clear false positive at or above `rule_min_confidence`, approved by the control plane, with no hard indicator, at most once per rule and target within 10 minutes, and not when that rule froze that target more than `rule_max_freezes` times in that window. `validate = false` on a rule, or `fp_check.rules = "off"`, keeps today's behaviour: no check, escalated at once. Host guards (reverse shells, netcat connect, preload write, daemon tamper) are never checked or thawed. `thawable` on the wire is unchanged (the fix agent's thaw); the outcome carries `validated`.

The outcome goes up as `contained` (`action` `thaw` or `fp_check`, `actor: "vm"`, `fp_check {...}` with the timings and `attempts`).

If the mode needs the model and none is set or it does not load, nyrend logs `nyrend: ERROR: ... degraded to rules and guards only` and keeps running with rules and guards. A confirmed known-bad pattern keeps its kind; anything else is reported as `anomaly`. Each freeze logs its event-to-freeze time.

The host profile (`--profile`, default `/etc/nyren/profile.toml`, `NYREN_PROFILE`) names what the host runs on purpose; candidates it expects are not escalated and its text goes into the model's prompt. Without the file nothing is expected. `packaging/profiles` holds `strict`, `boat` and `rules-only-wide`; `install.sh --profile boat` installs one.

Flags (env fallback in brackets): `--control-plane host:port | wss://host/path` [`NYREN_CONTROL_PLANE`; `wss://` is a WebSocket over TLS, see crates/nyren-proto/README.md; the old `--gateway` and `NYREN_GATEWAY` still work, the new name wins when both are set] (uplink: heartbeat every 2 s, `signal_batch` every second, commands from the control plane), `--model <gguf>` [`NYREN_MODEL`] (build with `--features llama`), `--threshold` (the model's verdict threshold; default by the model's file name: 0.967 for `nyren-1*`, 0.9 for any other), `--profile` [`NYREN_PROFILE`], `--hold [secs]` (pause each candidate with SIGSTOP until the model decides: resumed when judged benign or after `secs` without a verdict, default 5; never for profile-expected or protected units; off by default), `--print`, `--dry-run` (report, never freeze), `--decision-mode rules-then-model|rules-only|advisory|model-only` (above), `--no-licence-gate` (no licence gate: detection and freezing never depend on the licence, for self-hosted setups; `licence_gate = false` in profile.toml does the same).

`--record <file.jsonl>` appends every enriched event (`nyren_detect::Event`) as a JSON line, e.g. for detection traces; `--record /dev/stdout` prints them.

Evidence for the fix agent: from the moment nyrend reports an incident, it keeps that incident's event history (its process tree and unit, plus the 5 minutes before from an in-memory ring) in `/var/lib/nyren/incidents/<incident>/trace.jsonl` (root, 0700/0600; 64 MiB per incident, 256 MiB in all, 16 incidents). The control plane's `evidence_request` reads files, the incident's processes (`/proc` only) and that history, read-only, for an open incident only, with a compiled-in deny-list (secrets, credentials, the daemon's own state), customer data stores denied and database files metadata-only, secrets redacted, and per-incident budgets (300 requests, 16 MiB). Each request is one journal line, without content. The store is deleted on `incident_closed`, 2 h after the incident opened, and at daemon start (a restart drops every open store). The host profile can switch it off or narrow it:

```toml
[evidence]
access = "incident"           # or "off": no store, no ring, every request answered `off`
allow = ["/srv/app", "/etc"]  # optional: file questions only under these
allow_data = ["/var/backups"] # optional: data stores and database files readable under these
```

