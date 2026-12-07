# nyren-proto

Wire types for the VM <-> control plane uplink. The VM dials out; one JSON object per line, tagged by `msg`, every message carrying `"v": 1`. A line is at most 64 KiB (`MAX_LINE_BYTES`).

Two transports carry the same lines, chosen by the address (`NYREN_CONTROL_PLANE`):

- `host:port` or `tcp://host:port`: NDJSON over TCP, each line ending in `\n`.
- `wss://host/path`: a WebSocket over TLS (certificates verified against the compiled-in webpki roots and the system store; there is no switch to turn verification off). One text frame per line, both ways, the frame being the line without its `\n`; the VM also accepts a trailing `\n` and binary frames, and drops a frame over 64 KiB. The upgrade request carries `Authorization: Bearer <licence key>` (absent without a key), `X-Nyren-Machine-Id: <vm_id>` and `X-Nyren-Agent-Version`; nothing goes in the URL. The first messages after connecting are the same as over TCP (`licence_request` is still sent). The VM pings every 20 s and drops the link when nothing (pong or message) arrives for 60 s; it closes with 1000. Any close, a refused upgrade (401, 403) or a failed connect: the VM reconnects with backoff (250 ms doubling to 10 s, jittered) and keeps protecting meanwhile, queueing what it has to send.

The false-positive check can instead go straight to the LLM gateway (`[fp_check] via = "gateway"` in the profile): the VM posts the same `fp_check` object, without its newline, to `https://gateway.nyren.ai/v1/fp-check` (`gateway = "https://..."` in the same table overrides the origin) with `Authorization: Bearer <licence key>`, and reads the `fp_verdict` from the answer, whatever its status. `anomaly_detected` and `contained` still go to the control plane.

The JSON files in [`fixtures/`](fixtures) are the reference for every other implementation.

| Direction | `msg` | Fields | Fixture |
|---|---|---|---|
| VM -> control plane | `heartbeat`, every 2 s | `vm_id` (`/etc/machine-id`), `seq` (monotonic per daemon run), `ts` (RFC 3339), `agent_version`, `enforcing`, `frozen` (targets currently frozen), `licence_state?` (`valid`, `grace` or `unlicensed`; absent on builds without the licence gate or with it off), `sensors?` (`lsm_bpf`: `bpf` in the kernel's active LSM list; `outbound`: where outbound connections are seen: `lsm` (`lsm/socket_connect`), `tracepoint` (`syscalls/sys_enter_connect`, when the bpf LSM is off) or `off`; `self_protect`: bpf LSM active and `--enforce`; absent before 0.1.1), `protection?` (`lsm_enforcing`, `kill_switch`, `tamper`, `undone`), `stopping?` (`true` on the last heartbeat before a stop on SIGTERM, absent otherwise), `counters?` (`started_at`, `events_watched`, `candidates_scanned`: what the daemon handled since it started; absent before 0.1.1), `model?` (the loaded model's file name; absent when none is loaded) | `heartbeat.json`, `heartbeat-licence_state.json`, `heartbeat-sensors.json`, `heartbeat-protection.json`, `heartbeat-counters.json` |
| VM -> control plane | `event` | `vm_id`, `event`: a live-view event (`event::Event`) with `workload_id` = `vm_id`, of type `signal_batch`, `anomaly_detected`, `contained` or `licence_state_changed` | `event-*.json` |
| VM -> control plane | `reply` | `vm_id`, `command_id`, `ok`, `detail` | `reply.json` |
| VM -> control plane | `evidence`, the answer to `evidence_request` | `vm_id`, `command_id`, `incident_id`, `ok`, `result?` (op-specific, at most 48 KiB serialized), `error?` `{code, detail}` (`off`, `closed`, `denied`, `not_found`, `budget`, `invalid`, `io`), `truncated`, `redactions` (secrets replaced by `<redacted>`), `budget {requests_left, bytes_left}` | `evidence-*.json` |
| VM -> control plane | `licence_request`, once after each connect, then hourly | `vm_id`, `licence_key?` (the key the host was set up with; absent when none) | `licence_request.json`, `licence_request-with-key.json` |
| VM -> control plane | `fp_check`, right after a freeze on the model path that may be thawed, or by a host owner's rule with validation on (`context.incident.path` `model` or `rule`; for `rule` also `incident.rule_text` and `incident.min_confidence`); for one incident the first attempt always goes after its `anomaly_detected` and before its freeze's `contained`. A retry (no answer, link down, `fp_verdict.error`) re-sends the SAME `check_id` with `attempt` 2, 3, ...: the control plane must answer a repeated `check_id` with the verdict it gave the first time, not refuse it as a second check | `vm_id`, `check_id`, `incident_id`, `attempt?` (absent = 1), `context` (the incident, its window and history, processes, unit file, touched files, profile; at most 48 KiB; machine data, partly attacker-controlled) | `fp_check*.json` |
| control plane -> VM | `fp_verdict`, the answer to `fp_check` | `check_id`, `incident_id`, `approved` (the control plane's thaw policy allows a thaw; absent = false), `verdict?` (`false_positive`, `likely_malicious`, `unclear`), `confidence?` (0..1), `reasons`, `model`, `ms`, `refused?` (why not approved; an open set of strings), `error?` (no verdict). nyrend thaws only when approved and its own checks pass | `fp_verdict*.json` |
| control plane -> VM | `command` | `command_id`, `incident_id`, `action`: `thaw`, `kill` or `stop_unit` (anything else, `freeze` included, fails to parse) | `command-*.json` |
| control plane -> VM | `evidence_request` | `command_id`, `incident_id`, `query`: one read-only question about that open incident, tagged by `op`: `fs_stat {path}`, `fs_list {path, offset?, limit?}`, `fs_read {path, offset?, len?}`, `fs_grep {path, pattern, max_matches?}`, `proc_info {pid?}` (default: the target), `trace_query {pid?, kind?, since?, until?, path_prefix?, cursor?, limit?}`. There is no write op. A daemon without this feature answers with a `reply` (`ok: false`) for the `command_id` | `evidence_request-*.json` |
| control plane -> VM | `incident_closed` | `command_id`, `incident_id`: the fix agent is done; the VM deletes the incident's trace store and answers with a `reply` | `incident_closed.json` |
| control plane -> VM | `licence`, the answer to `licence_request` | `vm_id`, `valid`, `grace` (not valid, but inside the grace period), `detail`. nyrend's licence gate acts on it | `licence-*.json` |

Ids are opaque strings: `event_id` = `evt-<vm>-<run>-<n>` (the control plane dedupes on it), `incident_id` = `inc-<vm>-<run>-<n>` (the platform keys on it), where `<vm>` is the first 8 characters of `vm_id`, `<run>` a short random hex chosen at daemon start and `<n>` a counter per run.

Fields the VM adds to the live-view `data`:

- `anomaly_detected`: `kind` (`reverse_shell`, `suspicious_exec`, `credential_access`, `privilege_escalation`, `kernel_tamper`, `persistence`, `exfiltration`, `anomaly`), `target {pid, comm, unit?}`, `frozen`, `trace?`.
- `contained`: `trace?`; for the daemon's false-positive check `action` is `thaw` (thawed) or `fp_check` (kept frozen), with `actor: "vm"`, `reason` (the model's reasons), `fp_check {verdict, confidence?, model?, thawed, blocked?, freeze_to_answer_ms?, answer_to_thaw_ms?, freeze_to_thaw_ms?, attempts?, prior?}` (`blocked: "no_answer"` when every attempt failed; `attempts: 0` with `blocked` when the daemon sent no check for a freeze it validates, and why: `refrozen`, `rule_refrozen`, `human_only:<guard>`, `thawable_false`, `rule_unknown`; `prior: n` on a further check of a target the check thawed within 10 min, sent with its n earlier answers in `fp_check.context.prior_checks` `[{at, path, rule?, verdict, confidence?, reasons, frozen, thawed}]`, at most `[fp_check] refreeze_checks` (default 3) such checks, then `refrozen`) and, for a rule freeze, `validated` (`true` kept frozen, `false` thawed; absent when no check ran). `thawable` keeps its meaning for triage and the fix agent.
- `licence_state_changed` (no `incident_id`, one per transition of the licence gate): `from`, `to` (`valid`: protected; `grace`: protected, warn; `unlicensed`: no detection or freezing, self-protection released), `reason`, `since` (RFC 3339).

## Trace bounds

`Trace::bounded` enforces these and sets `truncated` when it cuts anything:

| Field | Bound |
|---|---|
| `process_tree` | 8 nodes, root-most first, the target last (the tail is kept) |
| `argv` | 8 entries per node, 256 bytes each |
| `files` | 32 |
| `network` | 32 |
| `actions` | 8 |
| any string | 512 bytes, cut on a char boundary |
| whole trace, serialized | 16 KiB: entries are dropped from the tails of `files` and `network` until it fits |
