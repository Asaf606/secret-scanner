<div align="center">

# 🔐 secret-scanner

**Find leaked API keys, tokens and passwords before they reach GitHub.**

[![CI](https://github.com/Asaf606/secret-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Asaf606/secret-scanner/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

</div>

---

`secret-scanner` is a command-line tool that detects credentials accidentally committed to source code. It scans files, staged changes and the full git history, and can run as a pre-commit hook that blocks a commit before a secret ever leaves your machine.

## Features

- **27 detection rules**: AWS, GitHub, GitLab, Google, Azure, Stripe, OpenAI, Anthropic, Hugging Face, Telegram, Slack, Discord, SendGrid, npm, PyPI, private keys, JWTs, database URLs, hardcoded passwords and more
- **Entropy analysis** to separate real secrets from ordinary strings
- **Pre-commit hook** that checks every commit automatically
- **Git history scan** that finds secrets removed from the code but still present in old commits
- **Low noise**: placeholders such as `changeme`, `<your-key>` and `${ENV_VAR}` are skipped
- **Masked output**: secrets are never printed in full
- **Text, JSON and SARIF reports** (SARIF integrates with GitHub Code Scanning)
- **Zero dependencies**: pure Python standard library

## Demo

```text
$ secret-scanner scan .

 CRITICAL  AWS Access Key ID  [aws-access-key-id]
  File:    config.py:3:22
  Secret:  AKIA************HK4M   entropy=4.12
  > AWS_ACCESS_KEY_ID = "AKIA************HK4M"

 HIGH  Telegram Bot Token  [telegram-bot-token]
  File:    config.py:4:23
  Secret:  6123**************************************H8iJ   entropy=4.99
  > TELEGRAM_BOT_TOKEN = "6123**************************************H8iJ"

 HIGH  Database URL with Password  [connection-string-password]
  File:    config.py:5:34
  Secret:  Sup*********4ss   entropy=3.19
  > DATABASE_URL = "postgres://admin:Sup*********4ss@db.internal:5432/app"

✖ Found 3 potential secret(s): 1 critical, 2 high
```

## Installation

```bash
git clone https://github.com/Asaf606/secret-scanner.git
cd secret-scanner
pip install .
```

Requires Python 3.10+ and git.

## Usage

```bash
secret-scanner scan .                     # scan a directory
secret-scanner scan --staged              # scan staged changes only
secret-scanner scan --history             # scan the entire git history
secret-scanner scan . --entropy           # also flag unknown high-entropy strings
secret-scanner scan . -f json -o report.json
secret-scanner scan . -f sarif -o report.sarif
secret-scanner rules                      # list all detection rules
```

### Pre-commit hook

```bash
secret-scanner install-hook               # block commits containing secrets
secret-scanner uninstall-hook
```

Or with the [pre-commit](https://pre-commit.com) framework:

```yaml
repos:
  - repo: https://github.com/Asaf606/secret-scanner
    rev: v1.0.0
    hooks:
      - id: secret-scanner
```

### GitHub Actions

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: Asaf606/secret-scanner@v1.0.0
  with:
    history: "true"
    fail-on: "high"
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | No secrets found |
| `1` | Secrets found |
| `2` | Error |

## False positives

| Method | Use case |
|--------|----------|
| `# secretscan:ignore` | Ignore a single line |
| `.secretscanignore` | Ignore files or folders (glob patterns) |
| `secret-scanner baseline` | Accept existing findings; new ones are still reported |
| `--exclude-rules <ids>` | Disable specific rules |

## If a secret was leaked

1. Revoke or rotate the key immediately.
2. Move it to an environment variable or a secret manager.
3. Optionally rewrite history with [`git filter-repo`](https://github.com/newren/git-filter-repo).

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

[MIT](LICENSE)
