"""Audit evidence behind the risk-metric headline.

Two denominator-carrying checks, no new claim:

* class gaps -- expected class instances the independent AST scan finds but
  SYRTH does not name. The denominator is provable class instances, not
  vulnerable records;
* spurious class labels -- SYRTH reports a class where the independent AST scan
  finds no matching sink. The denominator is reported class labels, not sink
  contacts, and it is NOT a false-positive rate: there is no reliable negative
  class and a reported class can be correct while the independent scanner is
  incomplete.

SYRTH remains a risk-surface tool; this audits its own evidence.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from benchmarks.risk_metrics import expected_classes
from syrth.scan import Finding, SyrthScanner

#: Matches benchmarks.risk_metrics / the published risk benchmark.
DEFAULT_THRESHOLD = 0.5


def _load_raw(path: str) -> list[dict[str, Any]]:
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"dataset not found: {path}")
    text = target.read_text(encoding="utf-8")
    if text.lstrip().startswith("["):
        loaded = json.loads(text)
        if not isinstance(loaded, list):
            raise ValueError(f"{path}: expected a JSON array")
        return [obj for obj in loaded if isinstance(obj, dict)]
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _meta(raw: dict[str, Any], index: int) -> dict[str, Any]:
    return {
        "record_index": index,
        "pair_id": raw.get("pair_id", ""),
        "kind": raw.get("kind", ""),
        "group": raw.get("group", ""),
        "tier": raw.get("evidence") or raw.get("tier") or "",
        "repo": raw.get("repo", ""),
        "commit": raw.get("commit", ""),
        "file": raw.get("file", ""),
        "function": raw.get("function", ""),
        "qualname": raw.get("qualname", ""),
        "label": raw.get("label") or raw.get("cwe") or "",
    }


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "lineno": finding.lineno,
        "sink": finding.sink,
        "sink_call": finding.sink_call,
        "confidence": round(finding.confidence, 4),
        "detector": finding.detector,
        "origins": list(finding.origins),
        "trace_id": finding.trace_id,
    }


def audit(
    raw_records: Sequence[dict[str, Any]],
    *,
    threshold: float = DEFAULT_THRESHOLD,
    dataset: str = "",
) -> dict[str, Any]:
    scanner = SyrthScanner(threshold=threshold)
    class_gap_items: list[dict[str, Any]] = []
    spurious_items: list[dict[str, Any]] = []

    expected_total = 0
    covered_total = 0
    reported_total = 0

    for index, raw in enumerate(raw_records, start=1):
        source = str(raw.get("source") or raw.get("code") or "")
        group = str(raw.get("group") or raw.get("advisory") or f"record-{index}")
        report = scanner.scan_source(source, group)

        expected = frozenset(expected_classes(source))
        reported = frozenset(finding.cwe for finding in report.findings)
        expected_total += len(expected)
        covered_total += len(expected & reported)
        reported_total += len(reported)
        meta = _meta(raw, index)

        for cwe in sorted(expected - reported):
            class_gap_items.append(
                {
                    **meta,
                    "class": cwe,
                    "reported_classes": sorted(reported),
                    "expected_classes": sorted(expected),
                }
            )

        for cwe in sorted(reported - expected):
            spurious_items.append(
                {
                    **meta,
                    "class": cwe,
                    "reported_classes": sorted(reported),
                    "expected_classes": sorted(expected),
                    "findings_for_class": [
                        _finding_to_dict(finding)
                        for finding in report.findings
                        if finding.cwe == cwe
                    ],
                }
            )

    return {
        "dataset": dataset,
        "threshold": threshold,
        "records": len(raw_records),
        "class_gaps": {
            "expected_total": expected_total,
            "covered": covered_total,
            "missed": expected_total - covered_total,
            "items": class_gap_items,
        },
        "spurious_class_labels": {
            "numerator": len(spurious_items),
            "denominator": reported_total,
            "items": spurious_items,
            "note": (
                "reported class with no matching sink in the independent AST "
                "scan; not a false-positive rate; no negative class"
            ),
        },
        "no_new_claim": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dataset", default="data/corpus-v1.1.jsonl")
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument("--json", required=True, help="write results here")
    args = parser.parse_args(argv)

    raw_records = _load_raw(args.dataset)
    payload = audit(raw_records, threshold=args.threshold, dataset=args.dataset)
    Path(args.json).write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {k: v for k, v in payload.items() if k not in {"class_gaps", "spurious_class_labels"}},
            indent=2,
        )
    )
    print(
        f"class_gaps: {payload['class_gaps']['missed']}/{payload['class_gaps']['expected_total']}"
    )
    print(
        f"spurious_class_labels: {payload['spurious_class_labels']['numerator']}/{payload['spurious_class_labels']['denominator']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
