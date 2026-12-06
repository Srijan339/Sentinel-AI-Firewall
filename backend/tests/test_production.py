"""Production defaults: required secrets, security headers, same-origin frontend."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from sentinel.auth.passwords import hash_password
from sentinel.config import Settings
from sentinel.main import create_app

HASH = hash_password("a long test-only password", log_n=10)


def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **overrides: object) -> Settings:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    values: dict[str, object] = {
        "database_url": f"sqlite:///{(tmp_path / 'p.db').as_posix()}",
        "audit_salt": SecretStr("test-salt"),
        **overrides,
    }
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


def client(s: Settings) -> TestClient:
    return TestClient(create_app(s))


def test_production_refuses_to_start_without_an_admin_password_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="SENTINEL_ADMIN_PASSWORD_HASH"):
        create_app(settings(tmp_path, monkeypatch, env="production"))


def test_production_starts_with_both_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    s = settings(tmp_path, monkeypatch, env="production", admin_password_hash=SecretStr(HASH))
    assert client(s).get("/health").status_code == 200


@pytest.mark.parametrize("path", ["/health", "/api/demo/chat", "/does-not-exist"])
def test_security_headers_on_every_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    r = client(settings(tmp_path, monkeypatch)).get(path)

    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert r.headers["x-frame-options"] == "DENY"
    assert "strict-transport-security" not in r.headers  # development: plain http


def test_hsts_only_in_production(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = settings(tmp_path, monkeypatch, env="production", admin_password_hash=SecretStr(HASH))
    hsts = client(s).get("/health").headers["strict-transport-security"]
    assert hsts.startswith("max-age=") and int(hsts.split("=")[1].split(";")[0]) >= 31536000


def test_streaming_responses_keep_their_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.gateway_helpers import make_gateway

    gw = make_gateway(tmp_path, monkeypatch)
    r = gw.client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {gw.key}"},
        json={"model": "m", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "data:" in r.text


def test_api_docs_are_off_in_production(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dev = client(settings(tmp_path, monkeypatch))
    assert dev.get("/docs").status_code == 200
    s = settings(tmp_path, monkeypatch, env="production", admin_password_hash=SecretStr(HASH))
    prod = client(s)
    assert prod.get("/docs").status_code == 404
    assert prod.get("/openapi.json").status_code == 404


def test_built_frontend_is_served_same_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><div id=root></div>", encoding="utf-8")
    (dist / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    c = client(settings(tmp_path, monkeypatch, static_dir=dist))

    index = c.get("/")
    assert index.status_code == 200 and "id=root" in index.text
    assert "frame-ancestors 'none'" in index.headers["content-security-policy"]
    assert c.get("/assets/app.js").text == "console.log(1)"
    # API routes win over the static mount, and API 404s stay JSON.
    assert c.get("/health").json()["status"] == "ok"
    missing = c.get("/api/nope")
    assert missing.status_code == 404
    assert missing.headers["content-type"].startswith("application/json")


def test_missing_static_dir_is_a_startup_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="SENTINEL_STATIC_DIR"):
        create_app(settings(tmp_path, monkeypatch, static_dir=tmp_path / "missing"))


def test_oversized_body_rejection_still_has_security_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The body-size limit answers before the app runs; that 413 must be covered too.
    c = client(settings(tmp_path, monkeypatch, max_request_bytes=64))
    r = c.post("/v1/chat/completions", content=b"x" * 1000)

    assert r.status_code == 413
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-request-id"]  # the request id still applies to every response


@pytest.mark.parametrize("with_frontend", [False, True])
def test_head_health_is_answered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, with_frontend: bool
) -> None:
    # Uptime monitors often send HEAD. Without its own route, HEAD /health got 405, or
    # 404 from the static mount when the frontend is served.
    overrides: dict[str, object] = {}
    if with_frontend:
        dist = tmp_path / "dist"
        dist.mkdir()
        (dist / "index.html").write_text("<!doctype html>", encoding="utf-8")
        overrides["static_dir"] = dist
    r = client(settings(tmp_path, monkeypatch, **overrides)).head("/health")

    assert r.status_code == 200
    assert r.content == b""
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
