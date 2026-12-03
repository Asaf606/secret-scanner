from __future__ import annotations

import stat
import sys
from pathlib import Path

from .git import repo_root, run_git

HOOK_MARKER = "# installed-by: secret-scanner"

HOOK_TEMPLATE = """#!/bin/sh
{marker}

"{python}" -m secretscanner scan --staged --fail-on {fail_on}
status=$?
if [ $status -eq 1 ]; then
  echo ""
  echo "Commit blocked by secret-scanner."
  echo "Remove the secret, use an environment variable, or mark a false positive"
  echo "with a '# secretscan:ignore' comment on that line."
fi
exit $status
"""


def hooks_dir() -> Path:
    root = repo_root()
    path = Path(run_git(["rev-parse", "--git-path", "hooks"], root).strip())
    return path if path.is_absolute() else root / path


def install_hook(force: bool = False, fail_on: str = "medium") -> Path:
    directory = hooks_dir()
    directory.mkdir(parents=True, exist_ok=True)
    hook = directory / "pre-commit"
    if hook.exists() and HOOK_MARKER not in hook.read_text(errors="ignore") and not force:
        raise FileExistsError(
            f"{hook} already exists and was not created by secret-scanner. Use --force to overwrite."
        )
    hook.write_text(HOOK_TEMPLATE.format(marker=HOOK_MARKER, python=sys.executable, fail_on=fail_on))
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook


def uninstall_hook() -> Path | None:
    hook = hooks_dir() / "pre-commit"
    if hook.exists() and HOOK_MARKER in hook.read_text(errors="ignore"):
        hook.unlink()
        return hook
    return None
