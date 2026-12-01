"""The evidence audit states denominators and does not invent a negative class."""

from __future__ import annotations

import json
from pathlib import Path

from benchmarks.evidence_audit import main


def test_class_gap_is_not_a_false_positive(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text(
        json.dumps(
            {
                "pair_id": "x",
                "kind": "vulnerable",
                "group": "g",
                "label": "CWE-434",
                "source": "def f():\n    return ImageField()\n",
                "repo": "r",
                "commit": "0" * 40,
                "file": "a.py",
                "function": "f",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    assert main(["--dataset", str(corpus), "--json", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["class_gaps"]["expected_total"] == 1
    assert payload["class_gaps"]["missed"] == 1
    assert payload["class_gaps"]["items"][0]["class"] == "CWE-434"
    assert payload["spurious_class_labels"]["numerator"] == 0
    assert payload["no_new_claim"] is True
