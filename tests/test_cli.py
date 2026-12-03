import json

import fakes
from secretscanner.cli import main


def make_project(tmp_path):
    (tmp_path / "app.py").write_text(f"KEY = '{fakes.AWS_KEY_ID}'\npassword = 'Baku2024Strong'\n")
    (tmp_path / "clean.py").write_text("print('nothing to see here')\n")
    return tmp_path


def test_exit_codes(tmp_path, capsys):
    project = make_project(tmp_path)
    assert main(["scan", str(project / "clean.py")]) == 0
    assert main(["scan", str(project)]) == 1
    assert main(["scan", str(project), "--fail-on", "critical"]) == 1
    assert main(["scan", str(project), "--exclude-rules", "aws-access-key-id", "--fail-on", "high"]) == 0
    assert main(["scan", str(project / "missing")]) == 2


def test_json_report(tmp_path, capsys):
    project = make_project(tmp_path)
    main(["scan", str(project), "-f", "json"])
    report = json.loads(capsys.readouterr().out)
    assert report["total"] == 2
    assert {f["rule_id"] for f in report["findings"]} == {"aws-access-key-id", "generic-password"}
    assert fakes.AWS_KEY_ID not in json.dumps(report)


def test_sarif_report(tmp_path):
    project = make_project(tmp_path)
    out = tmp_path / "report.sarif"
    main(["scan", str(project), "-f", "sarif", "-o", str(out)])
    sarif = json.loads(out.read_text())
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert {r["ruleId"] for r in results} == {"aws-access-key-id", "generic-password"}
    assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_baseline_workflow(tmp_path, monkeypatch, capsys):
    project = make_project(tmp_path)
    monkeypatch.chdir(project)
    assert main(["baseline", "."]) == 0
    assert (project / ".secretscan-baseline.json").exists()
    assert main(["scan", "."]) == 0
    (project / "new.py").write_text(f"T = '{fakes.GITHUB_TOKEN}'\n")
    assert main(["scan", "."]) == 1
    assert main(["scan", ".", "--no-baseline", "-f", "json"]) == 1


def test_ignore_file(tmp_path, monkeypatch):
    project = make_project(tmp_path)
    (project / ".secretscanignore").write_text("# test fixtures\napp.py\n")
    monkeypatch.chdir(project)
    assert main(["scan", "."]) == 0


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "github-token" in out and "telegram-bot-token" in out
