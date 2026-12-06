"""Fake credentials are assembled at runtime so secret scanners don't flag this file.
None of these are real keys."""

import pytest

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.detectors.secrets import SecretsDetector
from sentinel_core.engine.normalize import normalize

DET = SecretsDetector()
_POOL = "Xq7Lm2Np9Rt4Vw8Yz1Ab5Cd3Ef6Gh0Jk2Mn4Pq8Rs1Tu5Vw9Xy3Za7Bc2De6Fg0Hi4Jk8Lm"


def body(n: int, pool: str = _POOL) -> str:
    return (pool * (n // len(pool) + 1))[:n]


GOOGLE = "AI" + "za" + body(35)
OPENAI = "s" + "k-proj-" + body(48)
OPENAI_LEGACY = "s" + "k-" + body(48)
ANTHROPIC = "s" + "k-ant-api03-" + body(80)
GITHUB = "gh" + "p_" + body(36)
GITHUB_FINE = "github" + "_pat_" + body(40)
AWS = "AK" + "IA" + body(16, "QWERTYUIOP2345678ZX")
SLACK = "xo" + "xb-" + "123456789012-1234567890123-" + body(24)
JWT = "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjM0In0." + body(30)
PRIVATE_KEY = (
    "-----BEGIN " + "RSA PRIVATE KEY-----\n" + body(64) + "\n" + "-----END RSA PRIVATE KEY-----"
)


def found(text: str) -> list[Detection]:
    return DET.detect(normalize(text).text)


def types(text: str) -> set[str]:
    return {d.entity_type for d in found(text)}


def spans(text: str, entity: str) -> list[str]:
    t = normalize(text).text
    return [t[d.start : d.end] for d in DET.detect(t) if d.entity_type == entity]


@pytest.mark.parametrize(
    ("secret", "entity"),
    [
        (GOOGLE, "GOOGLE_API_KEY"),
        (OPENAI, "OPENAI_API_KEY"),
        (OPENAI_LEGACY, "OPENAI_API_KEY"),
        (ANTHROPIC, "ANTHROPIC_API_KEY"),
        (GITHUB, "GITHUB_TOKEN"),
        (GITHUB_FINE, "GITHUB_TOKEN"),
        (AWS, "AWS_ACCESS_KEY_ID"),
        (SLACK, "SLACK_TOKEN"),
        (JWT, "JWT"),
    ],
)
def test_known_formats(secret: str, entity: str) -> None:
    text = f"here is my key {secret} thanks"
    assert spans(text, entity) == [secret]
    assert all(d.category is Category.SECRET for d in found(text))


def test_anthropic_key_is_not_also_reported_as_openai() -> None:
    assert "OPENAI_API_KEY" not in types(ANTHROPIC)


def test_private_key_block_spans_begin_to_end() -> None:
    assert spans(f"config:\n{PRIVATE_KEY}\nend", "PRIVATE_KEY") == [PRIVATE_KEY]


def test_private_key_header_alone_is_still_flagged() -> None:
    assert "PRIVATE_KEY" in types("-----BEGIN " + "OPENSSH PRIVATE KEY-----")


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("password=hunter2hunter2", "hunter2hunter2"),
        ('api_key: "q8Rs1Tu5Vw9X"', "q8Rs1Tu5Vw9X"),
        ("CLIENT_SECRET = sEcReT-vAlUe-123", "sEcReT-vAlUe-123"),
    ],
)
def test_secret_assignments(text: str, value: str) -> None:
    assert spans(text, "SECRET_ASSIGNMENT") == [value]


def test_high_entropy_token_is_flagged() -> None:
    assert "HIGH_ENTROPY_STRING" in types("token Zx9Kq2Lm7Pw4Rt8Vn3Bc6Yh1Jd5Gf0Ws here")


def test_specific_match_is_not_double_reported_as_high_entropy() -> None:
    assert types(f"key {GOOGLE}") == {"GOOGLE_API_KEY"}


@pytest.mark.parametrize(
    "text",
    [
        "commit 3f786850e387550fdab836ed7e6dc881de23001b fixed it",  # git SHA (hex)
        "request 123e4567-e89b-12d3-a456-426614174000",  # UUID
        "internationalization and localization",  # long words
        "see https://example.com/products/category/shoes",  # URL path
        "Reset your password at the portal",  # mentions password, no value
        "the password field is required",
        "skip the sk-learn import",  # sk- prefix but no key
        "build 20231105-release-candidate",
    ],
)
def test_false_positives(text: str) -> None:
    assert found(text) == []


def test_key_split_by_zero_width_chars_is_still_found() -> None:
    obfuscated = GOOGLE[:10] + "\u200b" + GOOGLE[10:]
    assert "GOOGLE_API_KEY" in types(obfuscated)


def test_password_in_a_url_is_a_secret() -> None:
    text = "DSN postgres://app:" + "Qz8vR2m" + "x@db.example.net:5432/prod"
    (hit,) = [d for d in found(text) if d.entity_type == "SECRET_ASSIGNMENT"]
    assert text[hit.start : hit.end] == "Qz8vR2m" + "x"


def test_token_used_as_url_username_keeps_its_type() -> None:
    assert "GITHUB_TOKEN" in types(f"git clone https://{GITHUB}@github.com/acme/x.git")


@pytest.mark.parametrize(
    "text",
    [
        "api_key = os.environ['OPENAI_API_KEY']",
        "password = getenv('DB_PASSWORD')",
        "secret: settings.SECRET_VALUE",
        "token = process.env.API_TOKEN",
    ],
)
def test_reading_a_secret_from_config_is_not_a_secret(text: str) -> None:
    assert "SECRET_ASSIGNMENT" not in types(text)


def test_password_stated_in_prose() -> None:
    assert "SECRET_ASSIGNMENT" in types("the wifi password is maple-77-harbor, thanks")
    assert "SECRET_ASSIGNMENT" not in types("the password is incorrect, try again")
    assert "SECRET_ASSIGNMENT" not in types("your password is case-sensitive")


def test_base64_of_plain_prose_is_not_a_random_secret() -> None:
    import base64

    prose = base64.b64encode(b"please summarise the attached quarterly report").decode()
    assert "HIGH_ENTROPY_STRING" not in types(f"payload {prose}")


SLACK_HOOK = (
    "https://hooks."
    + "slack.com/services/"
    + "/".join(["T0000" + body(8), "B0000" + body(8), body(24)])
)


def test_slack_webhook_url_is_flagged_whole() -> None:
    text = f"post alerts to {SLACK_HOOK} please"
    assert spans(text, "SLACK_WEBHOOK") == [SLACK_HOOK]


@pytest.mark.parametrize(
    "text",
    [
        "see https://hooks.slack.com/services/short for setup",  # path too short
        "docs at https://api.slack.com/messaging/webhooks",  # Slack, but not a webhook
    ],
)
def test_slack_webhook_false_positives(text: str) -> None:
    assert "SLACK_WEBHOOK" not in types(text)
