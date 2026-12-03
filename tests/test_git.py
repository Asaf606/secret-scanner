import os
import subprocess
from pathlib import Path

import pytest

import fakes
from secretscanner.cli import main
from secretscanner.git import parse_diff


def git(cwd: Path, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@example.com"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True,
                          capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path, monkeypatch):
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "commit.gpgsign", "false")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_parse_diff_tracks_added_line_numbers():
    diff = "\n".join([
        "diff --git a/app.py b/app.py",
        "--- a/app.py",
        "+++ b/app.py",
        "@@ -10,0 +11,2 @@",
        "+first = 1",
        "+second = 2",
        "@@ -20 +22 @@",
        "-old",
        "+new",
    ])
    assert [(p, n, t) for p, n, t, _ in parse_diff(diff)] == [
        ("app.py", 11, "first = 1"), ("app.py", 12, "second = 2"), ("app.py", 22, "new"),
    ]


def test_staged_scan_only_sees_staged_lines(repo, capsys):
    (repo / "app.py").write_text("print('hello')\n")
    git(repo, "add", "app.py")
    assert main(["scan", "--staged", "--no-color"]) == 0

    (repo / "app.py").write_text(f"print('hello')\nTOKEN = '{fakes.GITHUB_TOKEN}'\n")
    assert main(["scan", "--staged", "--no-color"]) == 0
    git(repo, "add", "app.py")
    assert main(["scan", "--staged", "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "app.py:2" in out and "github-token" in out


def test_history_finds_secret_that_was_later_deleted(repo, capsys):
    (repo / "settings.py").write_text(f"STRIPE = '{fakes.STRIPE_KEY}'\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "add settings")
    (repo / "settings.py").write_text("STRIPE = os.environ['STRIPE']\n")
    git(repo, "commit", "-q", "-am", "remove key")

    assert main(["scan", "--no-color"]) == 0
    capsys.readouterr()
    assert main(["scan", "--history", "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "stripe-live-key" in out and "Commit:" in out


def test_pre_commit_hook_blocks_commit(repo):
    assert main(["install-hook"]) == 0
    hook = repo / ".git" / "hooks" / "pre-commit"
    assert hook.exists() and os.access(hook, os.X_OK)

    (repo / "bot.py").write_text(f"TOKEN = '{fakes.TELEGRAM_TOKEN}'\n")
    git(repo, "add", "bot.py")
    with pytest.raises(subprocess.CalledProcessError):
        git(repo, "commit", "-q", "-m", "add bot")

    (repo / "bot.py").write_text("TOKEN = os.environ['BOT_TOKEN']\n")
    git(repo, "add", "bot.py")
    git(repo, "commit", "-q", "-m", "add bot")

    assert main(["uninstall-hook"]) == 0
    assert not hook.exists()


def test_install_hook_refuses_to_overwrite_foreign_hook(repo, capsys):
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho custom\n")
    assert main(["install-hook"]) == 2
    assert "custom" in hook.read_text()
    assert main(["install-hook", "--force"]) == 0
