# Evidence audit (v1.1, post-registration)

A denominator-carrying audit of the numbers that underlie the risk benchmark.
No new claim is made; it lists where the current tool needs inspection.

Command:

```console
python -m benchmarks.evidence_audit --dataset data/corpus-v1.1.jsonl \
    --json data/evidence_audit-v1.1.json
```

Published output: `data/evidence_audit-v1.1.json`, re-derived by
`make evidence-audit` and by `make verify-published`.

## Class gaps

Expected class instances are found by the independent AST scan in
`benchmarks.risk_metrics.expected_classes`. A class gap is an expected class the
independent scan finds but SYRTH does not name. Denominator is provable class
instances, not vulnerable records.

On v1.1: `missed = 11`, `expected_total = 366`, `covered = 355`, consistent
with `data/risk_benchmark-v1.1.json`. The missed classes are CWE-22, CWE-611,
CWE-79. Each item records `pair_id`, `repo`, `commit`, `file`, `function`,
`tier`, `reported_classes`, `expected_classes` so the case can be inspected.
This is not precision; it does not say the source is vulnerable, only that an
expected sink class was not named.

## Spurious class labels

SYRTH reports a class where the independent AST scan finds no matching sink.
Denominator is reported class labels `(record, class)`, not sink contacts.
On v1.1: `numerator = 177`, `denominator = 532`, consistent with
`data/ablation-v1.1.json` `rows.full.spurious`. **This is not a
false-positive rate.** There is no reliable negative class; a reported class can
be correct while the independent scanner is incomplete. Each item records the
record and `findings_for_class`.

## Falsifier

If inspecting the listed records shows the independent scanner missed a sink or
the record label is wrong, the class-gap count shrinks; if a spurious label has
a matching sink the independent scanner did not model, it is not spurious. No
accuracy/precision/recall claim is made.
