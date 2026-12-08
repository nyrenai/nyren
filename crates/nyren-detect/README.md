# nyren-detect

Enriched kernel events, per-tree windows, the prefilter and the SLM verdict.

## Verdict

`Prefilter::push` returns a `Candidate`. Signatures freeze without a verdict; ambiguous candidates go to a `Judge`, which compares the next-token logits of the labels ` malicious` and ` benign` after a fixed prompt (`judge::verdict_prompt`) and returns the softmax probability. Positives get a one-line summary.

`LlamaJudge` runs any GGUF model through llama.cpp behind the `llama` feature (needs cmake and a C++ compiler). Swapping models is a change of `model_path` in its config:

```json
{ "model_path": "/var/lib/nyren/model.gguf", "threshold": 0.9, "n_ctx": 4096, "summary_tokens": 80 }
```

The installer's default model is [Nyren-1 Q4_K_M](https://huggingface.co/nyren/nyren-1) (Granite 4.0 350M Q4_K_M is the smaller previous default, via `install.sh granite`). nyrend picks the default threshold by the model's file name (`decide::model_threshold`; a `JudgeConfig` built directly defaults to 0.9): 0.967 for a name starting with `nyren-1`, 0.9 (`DEFAULT_MODEL_THRESHOLD`) for any other. Other models may need their own threshold through `--threshold`, set for their score range. Weights are not in this repository: the installer downloads them from the publisher, and the VM image (`packaging/image.sh`) ships the default model with its licence.

`StubJudge` returns a fixed probability, for tests and hosts without a model.

## Labelled traces

`Recorder` appends one JSON line per judged candidate:

```json
{"model":"granite-4.0-350m-Q4_K_M.gguf","decision":"ambiguous","kind":"anomaly","rule":"novelty","prefilter_score":0.35,"p_malicious":0.12,"threshold":0.9,"malicious":false,"window":{"root":"unit:nginx.service","events":[...]}}
```

`p_malicious` is null for signatures; `summary` is present on positives; `malicious` is the final label; `window.events` are `Event`s as in the fixtures.

## Decisions

`decide::decide` turns a candidate into a decision path. The decision mode (`decide::Mode`, `decision_mode` in profile.toml, nyrend `--decision-mode`) defaults to `rules-then-model`: rules and guards freeze at once, every other candidate goes to the on-VM model, and a verdict at or above the threshold freezes. `rules-only` (no model), `advisory` (the model reports, only rules and guards freeze) and `model-only` (every candidate goes to the model, the profile's rules and rule packs included) are opt-in. The host guards (`decide::HOST_GUARDS`: `/etc/ld.so.preload` write, the reverse-shell shape, daemon tamper) freeze in every mode.

Before a candidate is judged, the host profile's expectations and core-unit protection apply: a candidate the profile expects is not escalated, and the units the host cannot run without are never frozen by a model verdict.

## Rule packs

Opt-in groups of named rules (`rule_packs` in profile.toml, default `["base"]`), defined in `src/prefilter/packs.rs`. Each rule is a plain predicate over the window's last event and the events before it, and freezes like a profile `[[rules]]` entry with `action = "freeze"`.

| Pack | Rules |
|---|---|
| `base` | the prefilter, guards and the profile's own rules (always on) |
| `persistence` | `cron_or_unit_stages_payload`, `user_unit_outside_session`, `profile_hook_write`, `authorized_keys_added` |
| `credential-access` | `shadow_read_by_unknown`, `private_key_read` |
| `download-exec` | `staged_hidden_exec`, `fetch_piped_to_shell`, `exec_of_download` |
| `web-shell` | `service_shell_discovery` |

## Tests

`cargo test -p nyren-detect`. `fixtures/` holds short synthetic windows (`benign/`, `malicious/`, `model-only/`, labelled in `labels.json`) that the prefilter, guards and the `boat` and `strict` profiles (`packaging/profiles/`) are checked against; `rules-only-wide.toml` is checked to load with every pack; `eval::eval_fixtures` scores them per decision path.
