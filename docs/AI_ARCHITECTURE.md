# AI Architecture and Research Definition

## What the AI does

The AI layer is a read-only outcome-analysis system. It receives sanitized
task telemetry and estimates one of four outcome classes:

- `EXECUTION_COMPLETE`
- `OUTPUT_INCOMPLETE`
- `EXECUTION_FAILED`
- `INCONCLUSIVE`

Each estimate includes confidence and the telemetry event IDs used as
evidence. If confidence is below the configured threshold, the model abstains
and requests human review. An estimate is never treated as ground truth.

## How it works

```text
sanitized events.jsonl -> validated task windows -> numerical features
        -> logistic regression or optional GBT -> confidence/abstention
        -> offline evaluation report
```

The feature extractor uses event counts, timing, coarse output-size buckets,
prompt observations, socket state, and coarse error classes. It never uses
command text, raw output, credentials, destination identities, or identifiers
as predictive features. IDs are retained only for grouping and audit evidence.

The default learned model is deterministic multinomial logistic regression
implemented in pure Python. It uses full-batch gradient descent with L2
regularization. An optional scikit-learn gradient-boosted-tree adapter is
available for comparison. The rules and majority models are baselines; they
are not AI models.

## Why this qualifies as AI/ML

The learned model fits parameters from reviewed examples instead of using a
fixed hand-written decision table. During evaluation it predicts labels for
held-out groups that were not used for training. Performance is reported with
macro-F1, precision, recall, coverage, risk, false-success rate, calibration,
and a risk-coverage curve. Abstention makes uncertainty visible when evidence
is insufficient.

## Safety and authority boundary

The model has no socket, shell, payload, persistence, routing, reconnect, or
listener-control interface. It cannot select a task or execute a command. The
execution plane emits telemetry in one direction; the analysis plane produces
an estimate and report.

## Research protocol

Use independently reviewed labels stored separately from telemetry. Split data
by machine, collection period, and session so related events cannot appear in
both training and test sets. Keep synthetic fixtures labelled as synthetic;
they validate the plumbing but cannot support an accuracy claim.

The research question can be stated as:

> On held-out lab runs, can a classifier trained on permitted telemetry
> improve macro-F1 and reduce false-success claims compared with explicit
> rules, while abstaining when evidence is incomplete?

The final report should include dataset size, label-review process, model
version, feature list, split groups, random seed, threshold, confusion matrix,
per-class metrics, calibration, false-success rate, and known limits.

## FYP wording

> This project embeds a read-only supervised machine-learning component into
> an authorized lab assessment workflow. The component converts privacy-
> preserving session telemetry into fixed numerical features and predicts the
> observed task outcome using deterministic multinomial logistic regression. It
> reports confidence, abstains on weak evidence, preserves event references for
> auditability, and is evaluated against rules and majority baselines using
> group-held-out lab runs. The model has no authority to execute commands or
> control the assessment system.
