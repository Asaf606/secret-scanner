import pytest

import fakes
from secretscanner.scanner import Scanner


def ids(text: str) -> list[str]:
    return [f.rule_id for f in Scanner().scan_text(text, "x.py")]


@pytest.mark.parametrize(
    "line, rule_id",
    [
        (f'AWS_ACCESS_KEY_ID = "{fakes.AWS_KEY_ID}"', "aws-access-key-id"),
        (f"aws_secret_access_key = {fakes.AWS_SECRET}", "aws-secret-access-key"),
        (f'token = "{fakes.GITHUB_TOKEN}"', "github-token"),
        (f"GITLAB={fakes.GITLAB_TOKEN}", "gitlab-pat"),
        (f"const key = '{fakes.GOOGLE_KEY}';", "google-api-key"),
        (f"stripe.api_key = '{fakes.STRIPE_KEY}'", "stripe-live-key"),
        (f"SLACK={fakes.SLACK_TOKEN}", "slack-token"),
        (f'BOT_TOKEN = "{fakes.TELEGRAM_TOKEN}"', "telegram-bot-token"),
        (f"OPENAI_API_KEY={fakes.OPENAI_KEY}", "openai-api-key"),
        (fakes.PRIVATE_KEY_HEADER, "private-key"),
        (f"DATABASE_URL={fakes.DB_URL}", "connection-string-password"),
        (f'payment_api_key = "{fakes.GENERIC_API_KEY}"', "generic-api-key"),
        ('db_password = "Qw3rty!Baku2024"', "generic-password"),
        ('parol = "Gizli2024Sozum"', "generic-password"),
        ('şifrə: "Gizli2024Sozum"', "generic-password"),
    ],
)
def test_detects(line, rule_id):
    assert ids(line) == [rule_id]


@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme"',
        'password = "<your-password>"',
        'api_key = os.environ["API_KEY"]',
        "api_key = get_api_key_from_vault()",
        'password = "${DB_PASSWORD}"',
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
        "postgres://user:${PASSWORD}@localhost/db",
        "This line is completely innocent.",
        'secret_key = "aaaaaaaaaaaaaaaaaaaaaaaa"',
    ],
)
def test_ignores_placeholders_and_normal_code(line):
    assert ids(line) == []


def test_inline_ignore_comment():
    assert ids(f'token = "{fakes.GITHUB_TOKEN}"  # secretscan:ignore') == []
    assert ids(f'token = "{fakes.GITHUB_TOKEN}"  # pragma: allowlist secret') == []


def test_specific_rule_wins_over_generic():
    assert ids(f'api_key = "{fakes.GITHUB_TOKEN}"') == ["github-token"]


def test_multiple_secrets_on_one_line():
    assert ids(f"{fakes.AWS_KEY_ID} {fakes.GITHUB_TOKEN}") == ["aws-access-key-id", "github-token"]


def test_line_and_column_numbers():
    finding = Scanner().scan_text(f"first line\n  x = '{fakes.GITHUB_TOKEN}'\n", "a.py")[0]
    assert (finding.line, finding.column) == (2, 8)
