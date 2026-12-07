from pathlib import Path

from engendrix.tools.code_scan import scan_path


def test_detects_python_issues(tmp_path: Path):
    f = tmp_path / "app.py"
    f.write_text(
        "import subprocess\n"
        "subprocess.run(cmd, shell=True)\n"
        "data = eval(user_input)\n"
        "password = 'supersecret123'\n",
        encoding="utf-8",
    )
    hits = scan_path(tmp_path)
    ids = {h.rule.id for h in hits}
    assert "py-subprocess-shell" in ids
    assert "py-eval" in ids
    assert "hardcoded-secret" in ids


def test_skips_ignored_dirs(tmp_path: Path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("eval(x)", encoding="utf-8")
    assert scan_path(tmp_path) == []


def test_detects_aws_key(tmp_path: Path):
    (tmp_path / "conf.yaml").write_text("key: AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    hits = scan_path(tmp_path)
    assert any(h.rule.id == "aws-key" for h in hits)


def test_clean_code_has_no_hits(tmp_path: Path):
    (tmp_path / "ok.py").write_text("x = 1 + 1\nprint(x)\n", encoding="utf-8")
    assert scan_path(tmp_path) == []
