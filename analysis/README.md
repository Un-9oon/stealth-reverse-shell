# Outcome telemetry and analysis foundation

This directory implements the **data contract** from
[`PROJECT_SPEC.json`](../PROJECT_SPEC.json) and
[`docs/AI_HANDOVER.md`](../docs/AI_HANDOVER.md). It is deliberately
read-only: nothing here executes commands, selects tasks, controls a
listener or changes evasion.

> **Status.** Telemetry recording, schema validation and the shared
> listener bridge are implemented and tested. The classifier, dataset,
> oracle fixtures and evaluation are **not** implemented yet; no accuracy
> claim is made.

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
