from __future__ import annotations

import fnmatch
import hashlib
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

from .entropy import find_high_entropy_strings, shannon_entropy
from .rules import Rule, get_rules

INLINE_IGNORE_MARKERS = ("secretscan:ignore", "pragma: allowlist secret")

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", ".idea", ".vscode",
}

DEFAULT_EXCLUDED_FILES = {
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.pdf", "*.zip", "*.gz", "*.tar", "*.whl",
    "*.so", "*.dll", "*.exe", "*.bin", "*.woff", "*.woff2", "*.ttf", "*.mp4", "*.mp3",
    "*.min.js", "*.map", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
}

PLACEHOLDER_HINTS = (
    "example", "xxxx", "****", "changeme", "change_me", "your_", "your-", "yourpassword",
    "placeholder", "dummy", "sample", "redacted", "<", ">", "${", "{{", "%(", "process.env",
    "os.environ", "getenv", "env(", "null", "none", "undefined", "password123", "secret123",
)

IGNORE_FILE_NAME = ".secretscanignore"
MAX_FILE_SIZE = 2 * 1024 * 1024


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    file: str
    line: int
    column: int
    secret: str
    line_content: str
    entropy: float
    commit: str | None = None
    author: str | None = None
    date: str | None = None

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}:{self.file}:{self.secret}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    @property
    def masked_secret(self) -> str:
        return mask(self.secret)

    def to_dict(self, show_secret: bool = False) -> dict:
        data = asdict(self)
        data["fingerprint"] = self.fingerprint
        if not show_secret:
            data["secret"] = self.masked_secret
            data["line_content"] = self.line_content.replace(self.secret, self.masked_secret)
        return {k: v for k, v in data.items() if v is not None}


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    visible = min(4, len(secret) // 4)
    return secret[:visible] + "*" * (len(secret) - visible * 2) + secret[-visible:]


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(hint in lowered for hint in PLACEHOLDER_HINTS):
        return True
    if len(set(value)) <= 3:
        return True
    return False


@dataclass
class ScanOptions:
    rules: list[Rule] = field(default_factory=get_rules)
    entropy: bool = False
    ignore_patterns: list[str] = field(default_factory=list)
    baseline: set[str] = field(default_factory=set)
    max_file_size: int = MAX_FILE_SIZE


class Scanner:
    def __init__(self, options: ScanOptions | None = None) -> None:
        self.options = options or ScanOptions()


    def scan_line(self, text: str, path: str, lineno: int, **meta: str | None) -> list[Finding]:
        if any(marker in text for marker in INLINE_IGNORE_MARKERS):
            return []

        findings: list[Finding] = []
        covered: list[tuple[int, int]] = []
        lowered = text.lower()

        for rule in self.options.rules:
            if not rule.may_match(lowered):
                continue
            for match in rule.pattern.finditer(text):
                group = rule.secret_group if rule.pattern.groups >= rule.secret_group else 0
                secret = match.group(group)
                start, end = match.span(group)
                if not secret:
                    continue
                if any(s < end and start < e for s, e in covered):
                    continue
                entropy = shannon_entropy(secret)
                if rule.min_entropy and entropy < rule.min_entropy:
                    continue
                if rule.require_digit and not any(c.isdigit() for c in secret):
                    continue
                if rule.generic and looks_like_placeholder(secret):
                    continue
                if not rule.generic and "example" in secret.lower():
                    continue
                covered.append((start, end))
                findings.append(self._finding(rule.id, rule.name, rule.severity, path, lineno,
                                              start, secret, text, entropy, meta))

        if self.options.entropy:
            for column, value in find_high_entropy_strings(text):
                end = column + len(value)
                if any(s < end and column < e for s, e in covered):
                    continue
                if looks_like_placeholder(value):
                    continue
                covered.append((column, end))
                findings.append(self._finding("high-entropy-string", "High Entropy String", "low",
                                              path, lineno, column, value, text,
                                              shannon_entropy(value), meta))

        return [f for f in findings if f.fingerprint not in self.options.baseline]

    @staticmethod
    def _finding(rule_id, rule_name, severity, path, lineno, column, secret, text, entropy, meta):
        return Finding(
            rule_id=rule_id, rule_name=rule_name, severity=severity, file=path, line=lineno,
            column=column + 1, secret=secret, line_content=text.strip()[:300],
            entropy=round(entropy, 2), commit=meta.get("commit"), author=meta.get("author"),
            date=meta.get("date"),
        )

    def scan_lines(self, lines: Iterable[tuple[str, int, str, dict]]) -> list[Finding]:
        findings: list[Finding] = []
        for path, lineno, text, meta in lines:
            if self.is_ignored(path):
                continue
            findings.extend(self.scan_line(text, path, lineno, **meta))
        return findings


    def scan_text(self, content: str, path: str) -> list[Finding]:
        findings: list[Finding] = []
        for lineno, line in enumerate(content.split("\n"), start=1):
            findings.extend(self.scan_line(line, path, lineno))
        return findings

    def scan_file(self, file_path: Path, display_path: str | None = None) -> list[Finding]:
        display = display_path or str(file_path)
        try:
            if file_path.stat().st_size > self.options.max_file_size:
                return []
            raw = file_path.read_bytes()
        except OSError:
            return []
        if b"\x00" in raw[:8192]:
            return []
        return self.scan_text(raw.decode("utf-8", errors="replace"), display)

    def iter_files(self, root: Path) -> Iterator[tuple[Path, str]]:
        if root.is_file():
            yield root, root.as_posix()
            return
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_EXCLUDED_DIRS)
            for name in sorted(filenames):
                full = Path(dirpath) / name
                rel = full.relative_to(root).as_posix()
                if self.is_ignored(rel) or any(fnmatch.fnmatch(name, p) for p in DEFAULT_EXCLUDED_FILES):
                    continue
                yield full, rel

    def scan_path(self, root: Path) -> list[Finding]:
        findings: list[Finding] = []
        for full, rel in self.iter_files(root):
            findings.extend(self.scan_file(full, rel))
        return findings

    def is_ignored(self, path: str) -> bool:
        name = path.rsplit("/", 1)[-1]
        for pattern in self.options.ignore_patterns:
            if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(name, pattern):
                return True
            if pattern.endswith("/") and (path.startswith(pattern) or f"/{pattern}" in f"/{path}"):
                return True
        return False


def load_ignore_file(directory: Path) -> list[str]:
    ignore_file = directory / IGNORE_FILE_NAME
    if not ignore_file.is_file():
        return []
    patterns = []
    for line in ignore_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns
