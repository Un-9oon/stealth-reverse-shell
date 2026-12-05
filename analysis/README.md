# Outcome telemetry and analysis foundation

This directory implements the **data contract** from
[`PROJECT_SPEC.json`](../PROJECT_SPEC.json) and
[`docs/AI_HANDOVER.md`](../docs/AI_HANDOVER.md). It is deliberately
read-only: nothing here executes commands, selects tasks, controls a
listener or changes evasion.

> **Status.** Telemetry, schema validation, the shared listener bridge,
> task-window features, explicit rules, majority baseline, a pure-Python
> logistic-regression classifier, an optional scikit-learn GBT adapter,
> grouped splits, metrics and an evaluation CLI are implemented and
> tested. The committed fixtures are **synthetic**. No real dataset,
> reviewed oracle or measured performance exists yet.

---

## Why this layer exists

The classifier cannot be trained on terminal scrollback. It needs
structured, privacy-preserving observations with stable session and task
identifiers, and it must never see the ground-truth label during
inference.

The flow is one-way:

```text
lab run
  -> listener emits events.jsonl          (this directory)
  -> validator / sanitizer                (this directory)
  -> task windows + features              (future ml/)
  -> frozen prediction                    (future analysis/)
  -> separate oracle labels               (future lab/)
  -> offline evaluation                   (future evaluation/)
```

The execution plane never receives a return path from the model.

---

## What is recorded

Every line in `events.jsonl` is one JSON object with this closed set of
fields (`schema_version = "ers.outcome.input.v1"`):

| Field | Type | Meaning |
|---|---|---|
| `run_id` | string | Opaque run identifier (grouping only) |
| `session_id` | string | Opaque listener session identifier |
| `task_id` | string or null | Opaque task/window identifier |
| `window_id` | string or null | Opaque observation window |
| `event_id` | `e` + digits | Unique within the recording |
| `seq` | int | Monotonic per session |
| `event_type` | enum | See below |
| `t_rel_ms` | int | Milliseconds since recorder start |
| `output_bytes` | int or null | Byte count only, never content |
| `output_size_bucket` | enum or null | `0`, `1-15`, `16-64`, `65-256`, `257-1024`, `1025+` |
| `prompt_seen` | bool or null | Heuristic observation |
| `socket_closed` | bool or null | Transport state |
| `output_started` / `output_ended` | bool or null | Completeness hints |
| `error_class` | enum or null | Coarse class, never raw exception text |

Event types: `SESSION_OPEN`, `SESSION_CLOSE`, `SESSION_REJECTED`,
`TASK_START`, `TASK_END`, `COMMAND_DISPATCHED`, `OUTPUT_RECEIVED`,
`PROMPT_OBSERVED`, `PING`, `PONG`, `ERROR`.

### Never recorded

Command text, raw output, stdout/stderr contents, credentials, tokens,
environment dumps, file contents, destination identities, oracle labels,
scenario IDs and fault IDs. The validator rejects unknown fields and
raises a distinct error for these forbidden names.

`COMMAND_DISPATCHED` means a line left the listener. It does **not** prove
the endpoint executed it. `PROMPT_OBSERVED` is a heuristic and also does
not prove completion. That distinction is the research problem, not a
bug.

---

## Usage

```bash
# Telemetry is on by default. Bind defaults to loopback when the Tor
# hidden-service marker exists, otherwise 0.0.0.0 for direct lab use.
python3 ERS/listener.py 443 --run-id lab-2026-12-05

# Explicit bind / auth / custom directory
python3 ERS-W/listener.py 4443 --notls --host 127.0.0.1 \
  --token "$ERS_LISTENER_TOKEN" --run-id lab-2026-12-05

# Disable recording
python3 ERS/listener.py 443 --no-telemetry

# Validate a recording (exit 0 = valid)
python3 -m analysis.validate telemetry/lab-2026-12-05/events.jsonl
python3 -m analysis.validate --json telemetry/lab-2026-12-05/events.jsonl
```

The listener is single-session by design: a second concurrent client is
rejected with WebSocket close code `1013` and a `SESSION_REJECTED`
event. If `--token` is set, clients must send
`Authorization: Bearer <token>`; otherwise they are rejected with `1008`.
Both the token and the listener's TLS certificate are operator-side
controls, not model inputs.

### Event lifecycle

```text
SESSION_OPEN
TASK_START            (one dispatched line opens a window)
COMMAND_DISPATCHED
OUTPUT_RECEIVED       (byte count + bucket)
PROMPT_OBSERVED       (heuristic)
TASK_END
SESSION_CLOSE
```

A reconnect starts a new `session_id`; the run ID stays the same. A
second command before a prompt closes the previous window with
`TASK_END` and opens a new one.

---

## Offline evaluation

The pipeline is deliberately offline. It never opens a socket.

```bash
# Rules baseline
python3 -m analysis.evaluate \
  --events analysis/lab/fixtures/synthetic_events.jsonl \
  --oracle analysis/lab/oracle/synthetic_oracle.jsonl \
  --model rules

# Majority baseline
python3 -m analysis.evaluate ... --model majority

# Learned models
python3 -m analysis.evaluate ... --model logreg
python3 -m analysis.evaluate ... --model gbt   # requires scikit-learn
```

Useful flags: `--test-size 0.3`, `--seed 42`, `--threshold 0.45`,
`--out report.json`.

The report contains:

- `evidence_status` — `SYNTHETIC_FIXTURE_ONLY`, `MIXED_DO_NOT_REPORT_AS_MEASURED` or `LAB_DATA`;
- `coverage` / `risk` — how many tasks were predicted and how often those predictions were wrong;
- `false_success_rate` and `incorrect_success_claim_proportion`;
- per-class precision/recall/F1, confusion matrix and macro-F1;
- calibration bins and a risk-versus-coverage curve;
- every frozen prediction with its evidence event IDs.

### Synthetic fixtures

`analysis/lab/make_synthetic.py` writes deterministic fixtures for six
sessions across three machines. They exist to prove the pipeline and the
tests. Every oracle record is marked `"source": "synthetic"` and
`"harmless_task": true`; the evaluator refuses to present synthetic
results as measured evidence.

### What each model may do

| Model | Training | Notes |
|---|---|---|
| `rules` | none | Conservative; never infers `EXECUTION_FAILED` from missing output |
| `majority` | label prior | Lower bound; predicted class only |
| `logreg` | standardised features | Pure Python; deterministic full-batch GD |
| `gbt` | optional scikit-learn | Unavailable without the package; reported as such |

### Leakage rules

Splits group by `machine_id | collection_period | session_id`. The same
session can never appear on both sides. Labels are loaded only after
features are extracted, and IDs are never model inputs.

---

## Tests

Zero third-party test dependencies:

```bash
python3 -m unittest discover -s analysis/tests -t . -v
```

The tests cover schema rejection (unknown/forbidden fields, type
confusion), bucket mapping, sequence invariants, recorder file
permissions, idempotent close, auth checks and the validator CLI.

---

## Research contract

### Falsifiable hypothesis

**H1.** On held-out machines and collection periods, a classifier trained
on permitted observations improves macro-F1 and the false-success rate
over explicit rules for tasks with incomplete evidence, while abstaining
when the observations are insufficient.

**H0.** Rules are at least as good; the benchmark is still a valid
contribution because it measures the limit.

The synthetic fixtures cannot test H1. They only prove that the data,
feature, split, model and metric plumbing work. H1 requires real lab runs
and independently reviewed oracle labels.

### Boundaries

- The model is **read-only**: no execution, routing, reconnect or
  listener-control authority.
- Ground truth is recorded separately by lab fixtures and is never an
  inference feature.
- Splits must group by session and machine; otherwise results leak.
- Abstention is a first-class outcome when observations are incomplete.
- If rules match the model, report that honestly. The benchmark, not an
  obligatory "AI wins" claim, is the contribution.

See `PROJECT_SPEC.json` for the machine-readable acceptance criteria and
`docs/AI_HANDOVER.md` for milestones and exclusions.
