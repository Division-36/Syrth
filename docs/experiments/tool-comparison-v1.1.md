# Expanded tool comparison (v1.1, post-registration)

Date: 2026-11-24. This experiment was **not** pre-registered. It is an
exploratory extension of the registered cross-tool study, reported separately
and never pooled with Studies 3 and 4 or with the v1 capability table.

## Why it exists

The registered comparison scanned 24 whole worktrees with four instruments,
and the capability table used the frozen v1 corpus because Bandit and Semgrep
were unavailable in the expansion environment. Both tools are now installed
(Bandit 1.9.4, Semgrep 1.185.0), so the comparison can be re-run on the
expanded corpus with more instruments and more repositories.

## Populations

- **Snippet layer:** 738 records / 369 pairs. Thirty-one pairs change only
  module-level code (a decorator, a default, a comment): the vulnerable and
  patched *function bodies* are identical, so the mitigation column would
  compare a snippet with itself. Those pairs are excluded from that column by
  the harness and the count is published; class and sink coverage still use
  every record. The independent AST ground truth yields 366 provable class
  instances and 710 sink contacts.
- **Whole-tree layer:** 43 repositories, one fix commit each, at the vulnerable
  revision. All 43 clones were already present locally; no new cloning was
  done.

## Instruments

Nine snippet instruments: SYRTH, Bandit, Semgrep with six rule sets
(`p/security-audit`, `p/owasp-top-ten`, `p/python`, `p/flask`, `p/django`,
`p/fastapi`), and Ruff with `--select S`. A rule set is part of the instrument:
collapsing the Semgrep configurations would hide which rules produced a count.

Four whole-tree instruments: SYRTH with the call graph, Bandit, Semgrep with
`p/security-audit`, and Ruff with `--select S`.

## Snippet results

Every cell carries its denominator. Class and sink coverage are against the
same independent AST scan; the fix column counts pairs where the tool named
the class before the fix.

| Instrument | Classes named | Sinks flagged | Fix noticed |
|---|---|---|---|
| SYRTH | 360/366 | 670/710 | 20/203 |
| Bandit 1.9.4 | 38/366 | 17/710 | 13/115 |
| Semgrep security-audit | 33/366 | 98/710 | 11/41 |
| Semgrep owasp-top-ten | 4/366 | 4/710 | 3/10 |
| Semgrep python | 4/366 | 4/710 | 3/10 |
| Semgrep flask | 4/366 | 4/710 | 2/4 |
| Semgrep django | 2/366 | 0/710 | 0/1 |
| Semgrep fastapi | 0/366 | 0/710 | 0/0 |
| Ruff `--select S` | 0/366 | 97/710 | 0/0 |

Ruff publishes no CWE metadata, so its 229 findings are recorded as unmapped
and it is scored only on the sink axis. A zero with a zero denominator is an
absence of measurement, not a perfect score.

## Whole-tree results

Co-location means the tool reported in a file/function where SYRTH emitted a
certificate. It is not precision or recall.

| Instrument | Findings | Co-located | Labelled file | Labelled function |
|---|---|---|---|---|
| SYRTH | 663,247 | 11,010/11,010 | 39/43 | 21/43 |
| Bandit | 148,840 | 3,024/63,224 | 30/43 | 9/43 |
| Semgrep | 1,608 | 358/658 | 16/43 | 4/43 |
| Ruff | 101,861 | 2,364/43,961 | 29/43 | 9/43 |

The matched capability profile in `data/tool_capability-v1.1.json` reports the
absolute margins over the next-best instrument on the same populations:
sink coverage 670/710 vs 98/710 (+572), class coverage 360/366 vs 38/366
(+322), and labelled function 21/43 vs 9/43 (+12). These are counts on a fixed
population, not accuracy differences.

## Reproduction

```console
python -m benchmarks.competitors --dataset data/corpus-v1.1.jsonl \
    --json data/competitor_benchmark-v1.1.json
python -m benchmarks.tool_comparison --dataset data/corpus-v1.1.jsonl \
    --repos experiments/scratch/repos --json data/tool_comparison-v1.1.json
python -m benchmarks.tool_capability_study \
    --competitors data/competitor_benchmark-v1.1.json \
    --trees data/tool_comparison-v1.1.json \
    --json data/tool_capability-v1.1.json
make verify-published
```

Bandit and Semgrep must be on `PATH` (or in `~/.local/bin`); the whole-tree
run took about 2,600 seconds of tool time on one machine and checkpoints after
each repository.

## What this does not show

The comparison is post-registration and exploratory. The rule sets are not
independent samples of the same tool, the 31 identical-body pairs are absent
from the mitigation columns only, and co-location is not correctness. No
precision, recall, accuracy or state-of-the-art claim is made.
