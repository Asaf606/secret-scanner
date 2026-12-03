from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITIES = ("low", "medium", "high", "critical")


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    regex: str
    severity: str
    description: str = ""
    secret_group: int = 1
    min_entropy: float = 0.0
    keywords: tuple[str, ...] = ()
    generic: bool = False
    require_digit: bool = False
    pattern: re.Pattern = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "pattern", re.compile(self.regex))

    def may_match(self, lowered_line: str) -> bool:
        return not self.keywords or any(k in lowered_line for k in self.keywords)


RULES: tuple[Rule, ...] = (
    Rule(
        id="private-key",
        name="Private Key",
        regex=r"(-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)",
        severity="critical",
        description="PEM / OpenSSH / PGP private key block",
        keywords=("private key",),
    ),
    Rule(
        id="aws-access-key-id",
        name="AWS Access Key ID",
        regex=r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b",
        severity="critical",
        keywords=("akia", "asia", "abia", "acca"),
    ),
    Rule(
        id="aws-secret-access-key",
        name="AWS Secret Access Key",
        regex=r"""(?i)aws[\w\-]{0,30}\s*[:=]\s*['"]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])""",
        severity="critical",
        min_entropy=4.0,
        keywords=("aws",),
    ),
    Rule(
        id="google-api-key",
        name="Google API Key",
        regex=r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])",
        severity="high",
        keywords=("aiza",),
    ),
    Rule(
        id="google-oauth-client-secret",
        name="Google OAuth Client Secret",
        regex=r"\b(GOCSPX-[A-Za-z0-9_\-]{28})(?![A-Za-z0-9_\-])",
        severity="high",
        keywords=("gocspx-",),
    ),
    Rule(
        id="azure-storage-key",
        name="Azure Storage Account Key",
        regex=r"AccountKey=([A-Za-z0-9+/]{86}==)",
        severity="critical",
        keywords=("accountkey=",),
    ),
    Rule(
        id="github-token",
        name="GitHub Token",
        regex=r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b",
        severity="critical",
        keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    Rule(
        id="github-fine-grained-pat",
        name="GitHub Fine-Grained Token",
        regex=r"\b(github_pat_[A-Za-z0-9_]{82})\b",
        severity="critical",
        keywords=("github_pat_",),
    ),
    Rule(
        id="gitlab-pat",
        name="GitLab Personal Access Token",
        regex=r"\b(glpat-[A-Za-z0-9_\-]{20})(?![A-Za-z0-9_\-])",
        severity="critical",
        keywords=("glpat-",),
    ),
    Rule(
        id="npm-token",
        name="npm Access Token",
        regex=r"\b(npm_[A-Za-z0-9]{36})\b",
        severity="high",
        keywords=("npm_",),
    ),
    Rule(
        id="pypi-token",
        name="PyPI API Token",
        regex=r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})",
        severity="high",
        keywords=("pypi-",),
    ),
    Rule(
        id="openai-api-key",
        name="OpenAI API Key",
        regex=r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})",
        severity="high",
        keywords=("t3blbkfj",),
    ),
    Rule(
        id="anthropic-api-key",
        name="Anthropic API Key",
        regex=r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})",
        severity="high",
        keywords=("sk-ant-",),
    ),
    Rule(
        id="huggingface-token",
        name="Hugging Face Token",
        regex=r"\b(hf_[A-Za-z]{34})\b",
        severity="high",
        keywords=("hf_",),
    ),
    Rule(
        id="telegram-bot-token",
        name="Telegram Bot Token",
        regex=r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})(?![A-Za-z0-9_\-])",
        severity="high",
        keywords=(":aa",),
    ),
    Rule(
        id="slack-token",
        name="Slack Token",
        regex=r"\b(xox[abposr]-[A-Za-z0-9\-]{10,})",
        severity="high",
        keywords=("xox",),
    ),
    Rule(
        id="slack-webhook",
        name="Slack Webhook URL",
        regex=r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)",
        severity="medium",
        keywords=("hooks.slack.com",),
    ),
    Rule(
        id="discord-webhook",
        name="Discord Webhook URL",
        regex=r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+)",
        severity="medium",
        keywords=("discord",),
    ),
    Rule(
        id="discord-bot-token",
        name="Discord Bot Token",
        regex=r"\b([MNO][A-Za-z\d_\-]{23,25}\.[A-Za-z\d_\-]{6}\.[A-Za-z\d_\-]{27,38})\b",
        severity="high",
        min_entropy=4.0,
    ),
    Rule(
        id="sendgrid-api-key",
        name="SendGrid API Key",
        regex=r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])",
        severity="high",
        keywords=("sg.",),
    ),
    Rule(
        id="twilio-api-key",
        name="Twilio API Key",
        regex=r"\b(SK[0-9a-f]{32})\b",
        severity="medium",
        min_entropy=3.0,
        keywords=("sk",),
    ),
    Rule(
        id="mailgun-api-key",
        name="Mailgun API Key",
        regex=r"\b(key-[0-9a-z]{32})\b",
        severity="medium",
        min_entropy=3.0,
        keywords=("key-",),
    ),
    Rule(
        id="stripe-live-key",
        name="Stripe Live Secret Key",
        regex=r"\b((?:sk|rk)_live_[A-Za-z0-9]{24,})\b",
        severity="critical",
        keywords=("_live_",),
    ),
    Rule(
        id="connection-string-password",
        name="Database URL with Password",
        regex=r"""\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://[^\s:/@'"]+:([^\s@'"/]{3,})@[^\s'"]+""",
        severity="high",
        keywords=("://",),
        generic=True,
    ),
    Rule(
        id="jwt",
        name="JSON Web Token",
        regex=r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
        severity="medium",
        keywords=("eyj",),
    ),
    Rule(
        id="generic-api-key",
        name="Generic API Key / Token",
        regex=(
            r"""(?i)[\w.\-]*(?:api[_\-]?key|apikey|access[_\-]?token|auth[_\-]?token|"""
            r"""secret[_\-]?key|client[_\-]?secret|private[_\-]?token)[\w.\-]*['"]?\s*(?::=|=>|[:=])\s*"""
            r"""['"]?([A-Za-z0-9_\-+/=.]{16,})"""
        ),
        severity="high",
        min_entropy=3.5,
        keywords=("key", "token", "secret"),
        generic=True,
        require_digit=True,
    ),
    Rule(
        id="generic-password",
        name="Hardcoded Password",
        regex=(
            r"""(?i)[\w.\-]*(?:password|passwd|pwd|parol|sifre|şifrə)[\w.\-]*['"]?\s*(?::=|=>|[:=])\s*"""
            r"""['"]([^'"\s]{6,})['"]"""
        ),
        severity="medium",
        keywords=("pass", "pwd", "parol", "sifre", "şifrə"),
        generic=True,
    ),
)


def get_rules(enabled: set[str] | None = None, disabled: set[str] | None = None) -> list[Rule]:
    rules = list(RULES)
    if enabled:
        rules = [r for r in rules if r.id in enabled]
    if disabled:
        rules = [r for r in rules if r.id not in disabled]
    return rules
