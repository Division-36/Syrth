"""Trust boundaries when the scanner is pointed at untrusted source."""

from __future__ import annotations

import sys
from pathlib import Path

from test_patch_and_benchmarks import RCE, first_finding

import syrth.scan as scan_module
from syrth.patch import CommandBackend
from syrth.scan import SyrthScanner


def test_oversized_file_is_reported_not_read(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(scan_module, "MAX_FILE_BYTES", 8)
    target = tmp_path / "huge.py"
    target.write_text("def f(): pass\n", encoding="utf-8")
    report = SyrthScanner().scan_file(str(target))
    assert report.errors
    assert "exceeds 8 bytes" in report.errors[0][1]


def test_symlinks_are_not_followed(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.py"
    secret.write_text("import os\ndef f(x):\n    os.system(x)\n", encoding="utf-8")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "link.py").symlink_to(secret)
    (tree / "linked_dir").symlink_to(outside, target_is_directory=True)

    report = SyrthScanner().scan_paths([str(tree)])
    assert report.errors == []
    assert not report.traces


def test_a_directory_is_not_read_as_source(tmp_path: Path):
    directory = tmp_path / "dir.py"
    directory.mkdir()
    report = SyrthScanner().scan_file(str(directory))
    assert report.errors
    assert "not a regular file" in report.errors[0][1]


def test_jsonpickle_decode_is_an_unsafe_sink():
    from syrth.registry import canonical_sink
    from syrth.scan import SyrthScanner

    assert canonical_sink("jsonpickle.decode") == "DESER_UNSAFE"
    source = "import jsonpickle\ndef f(p):\n    return jsonpickle.decode(p)\n"
    report = SyrthScanner().scan_source(source, "x.py")
    assert "CWE-502" in {finding.cwe for finding in report.findings}


def test_fix_without_a_file_is_refused(capsys):
    from syrth.scan import main

    assert main(["--path", "RLTESTS", "--fix"]) == 2
    assert "--fix needs --file" in capsys.readouterr().err


def test_control_characters_are_escaped_in_text_output():
    from syrth.scan import _render_text

    source = 'import os\ndef f(x):\n    os.system("\\x1b[2J" + x)\n'
    report = SyrthScanner().scan_source(source, "evil\x1b.py")
    text = _render_text(report)
    assert "\x1b" not in text
    assert "\\x1b" in text


def test_patch_command_uses_a_private_temp_dir(tmp_path: Path):
    seen = tmp_path / "arg.txt"
    script = tmp_path / "record.py"
    script.write_text(
        f"import pathlib, sys\npathlib.Path({str(seen)!r}).write_text(sys.argv[1])\n"
        "sys.stdout.write(pathlib.Path(sys.argv[1]).read_text())\n",
        encoding="utf-8",
    )
    backend = CommandBackend([sys.executable, str(script)], name="test")
    scanner = SyrthScanner()
    report, finding = first_finding(RCE, scanner)
    backend.propose(RCE, finding, report.traces[0])

    target = Path(seen.read_text(encoding="utf-8"))
    assert target.name == "input.py"
    assert target.parent.parent != Path.cwd()
    assert not target.exists()
    assert not Path(".syrth-patch").exists()
