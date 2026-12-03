from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Iterator

HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
COMMIT_MARKER = "\x1ecommit\x1f"


class GitError(RuntimeError):
    pass


def run_git(args: list[str], cwd: Path | None = None) -> str:
    try:
        result = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, check=True,
        )
    except FileNotFoundError as exc:
        raise GitError("git is not installed or not on PATH") from exc
    except subprocess.CalledProcessError as exc:
        raise GitError(exc.stderr.decode("utf-8", errors="replace").strip()) from exc
    return result.stdout.decode("utf-8", errors="replace")


def repo_root(cwd: Path | None = None) -> Path:
    return Path(run_git(["rev-parse", "--show-toplevel"], cwd).strip())


def parse_diff(diff: str) -> Iterator[tuple[str, int, str, dict]]:
    meta: dict = {}
    path: str | None = None
    lineno = 0
    for line in diff.split("\n"):
        if line.startswith(COMMIT_MARKER):
            commit, author, date = (line[len(COMMIT_MARKER):].split("\x1f") + ["", ""])[:3]
            meta = {"commit": commit[:12], "author": author, "date": date}
            path = None
            continue
        if line.startswith("diff --git "):
            path = None
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            path = None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            continue
        if line.startswith("--- "):
            continue
        header = HUNK_HEADER.match(line)
        if header:
            lineno = int(header.group(1))
            continue
        if path is None:
            continue
        if line.startswith("+"):
            yield path, lineno, line[1:], dict(meta)
            lineno += 1
        elif line.startswith(" "):
            lineno += 1


def staged_lines(cwd: Path | None = None) -> Iterator[tuple[str, int, str, dict]]:
    diff = run_git(["diff", "--cached", "--no-color", "--no-ext-diff", "-U0", "--diff-filter=ACMR"], cwd)
    yield from parse_diff(diff)


def history_lines(cwd: Path | None = None, since: str | None = None) -> Iterator[tuple[str, int, str, dict]]:
    args = [
        "log", "-p", "--all", "--no-color", "--no-ext-diff", "-U0", "--date=short",
        f"--format={COMMIT_MARKER}%H\x1f%an\x1f%ad",
    ]
    if since:
        args.append(f"--since={since}")
    yield from parse_diff(run_git(args, cwd))
