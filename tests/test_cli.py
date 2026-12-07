from pathlib import Path

from engendrix.cli import main


def test_checks_command(capsys):
    assert main(["checks"]) == 0
    out = capsys.readouterr().out
    assert "SAST) rules" in out
    assert "py-eval" in out


def test_scan_code_offline(tmp_path: Path, capsys):
    (tmp_path / "bad.py").write_text("eval(x)\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = main(["scan", "--code", str(tmp_path), "-o", str(out_dir)])
    assert rc == 0
    report = next(out_dir.rglob("report.md"))
    assert "Engendrix security report" in report.read_text(encoding="utf-8")


def test_fail_on_triggers_exit(tmp_path: Path):
    (tmp_path / "bad.py").write_text("eval(x)\n", encoding="utf-8")
    rc = main(["scan", "--code", str(tmp_path), "-o", str(tmp_path / "o"),
               "--fail-on", "High"])
    assert rc == 2
