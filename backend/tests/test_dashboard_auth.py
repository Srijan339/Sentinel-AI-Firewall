"""Dashboard auth: admin login with an httpOnly SameSite=Strict session cookie, CSRF
token + same-origin checks on writes, and read-only anonymous access in demo mode.
The admin key stays a machine credential for scripts and is never needed in a browser."""

import logging
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import select

from sentinel.auth.passwords import hash_password, is_valid_hash, verify_password
from sentinel.auth.sessions import SessionStore
from sentinel.store.db import Database
from sentinel.store.models import AuthEvent
from tests.gateway_helpers import EMAIL, Gateway, make_gateway

PASSWORD = "correct horse battery staple (test only)"  # noqa: S105 - test fixture
# Cheap scrypt parameters keep the tests fast; production hashes use log2(N)=17.
PASSWORD_HASH = hash_password(PASSWORD, log_n=10)


def gateway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **overrides: Any) -> Gateway:
    values: dict[str, Any] = {"admin_password_hash": SecretStr(PASSWORD_HASH), **overrides}
    return make_gateway(tmp_path, monkeypatch, **values)


@pytest.fixture
def gw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Gateway:
    return gateway(tmp_path, monkeypatch)


def login(gw: Gateway, password: str = PASSWORD, **headers: str) -> Any:
    return gw.client.post("/api/auth/login", json={"password": password}, headers=headers)


def csrf(gw: Gateway) -> str:
    token = gw.client.get("/api/auth/session").json()["csrf_token"]
    assert isinstance(token, str) and len(token) >= 32
    return token


def use_cookie(gw: Gateway, value: str) -> None:
    """Replace the client's session cookie (set() alone would add a second one)."""
    gw.client.cookies.clear()
    gw.client.cookies.set("sentinel_session", value)


def put_policy(gw: Gateway, headers: dict[str, str]) -> Any:
    return gw.client.put("/api/policies", json={"name": "fintech-pci"}, headers=headers)


# ---- Password hashing -------------------------------------------------------------------------


def test_password_hash_round_trip_and_format() -> None:
    encoded = hash_password("s3cret", log_n=10)

    assert encoded.startswith("scrypt$10$8$1$") and "s3cret" not in encoded
    assert is_valid_hash(encoded)
    assert verify_password("s3cret", encoded)
    assert not verify_password("s3cret ", encoded)
    assert hash_password("s3cret", log_n=10) != encoded  # random salt


@pytest.mark.parametrize(
    "bad",
    ["", "plaintext", "scrypt$10$8$1$zz", "bcrypt$10$8$1$AAAA$AAAA", "scrypt$40$8$1$AAAA$AAAA"],
)
def test_malformed_hashes_never_verify(bad: str) -> None:
    assert not is_valid_hash(bad)
    assert not verify_password("anything", bad)


def test_startup_fails_on_a_malformed_password_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="SENTINEL_ADMIN_PASSWORD_HASH"):
        gateway(tmp_path, monkeypatch, admin_password_hash=SecretStr("not-a-hash"))


# ---- Login and session cookie -----------------------------------------------------------------


def test_login_sets_an_httponly_strict_session_cookie(gw: Gateway) -> None:
    r = login(gw)

    assert r.status_code == 200
    assert r.json()["role"] == "admin"
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("sentinel_session=")
    lowered = cookie.lower()
    assert "httponly" in lowered and "samesite=strict" in lowered and "path=/" in lowered
    assert PASSWORD not in cookie


def test_production_cookie_is_secure_with_host_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = gateway(tmp_path, monkeypatch, env="production")

    cookie = login(gw).headers["set-cookie"]

    assert cookie.startswith("__Host-sentinel_session=")
    assert "secure" in cookie.lower()


def test_wrong_password_gets_a_generic_401(gw: Gateway) -> None:
    r = login(gw, "wrong")

    assert r.status_code == 401
    assert r.json()["error"]["code"] == "invalid_credentials"
    assert "set-cookie" not in r.headers


def test_login_attempts_are_rate_limited(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gw = gateway(tmp_path, monkeypatch, login_rate_limit_burst=3)

    codes = [login(gw, "wrong").status_code for _ in range(4)]

    assert codes == [401, 401, 401, 429]
    assert login(gw).status_code == 429  # even the right password waits
    assert "retry-after" in {k.lower() for k in login(gw).headers}


def test_login_is_disabled_without_a_password_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = make_gateway(tmp_path, monkeypatch)

    r = login(gw)

    assert r.status_code == 503
    assert r.json()["error"]["code"] == "login_disabled"


def test_login_from_a_foreign_origin_is_refused(gw: Gateway) -> None:
    assert login(gw, origin="https://evil.example").status_code == 403
    assert login(gw, **{"sec-fetch-site": "cross-site"}).status_code == 403


def test_session_endpoint_reports_state(gw: Gateway) -> None:
    anon = gw.client.get("/api/auth/session").json()
    assert anon == {
        "authenticated": False,
        "role": None,
        "csrf_token": None,
        "demo_mode": False,
        "login_enabled": True,
    }

    login(gw)
    me = gw.client.get("/api/auth/session").json()
    assert me["authenticated"] is True and me["role"] == "admin"


def test_new_login_replaces_the_session_id(gw: Gateway) -> None:
    first = login(gw).cookies["sentinel_session"]
    second = login(gw).cookies["sentinel_session"]

    assert first != second
    use_cookie(gw, first)
    assert gw.client.get("/api/logs").status_code == 401  # the old session is gone


# ---- Session access and CSRF --------------------------------------------------------------------


def test_session_can_read_admin_routes(gw: Gateway) -> None:
    login(gw)

    for path in ("/api/logs", "/api/stats", "/api/policies"):
        assert gw.client.get(path).status_code == 200


def test_writes_with_a_session_need_the_csrf_token(gw: Gateway) -> None:
    login(gw)
    token = csrf(gw)

    assert put_policy(gw, {}).status_code == 403
    assert put_policy(gw, {"X-CSRF-Token": "0" * len(token)}).status_code == 403
    assert put_policy(gw, {"X-CSRF-Token": token}).status_code == 200


def test_writes_from_a_foreign_origin_are_refused_even_with_the_token(gw: Gateway) -> None:
    login(gw)
    token = csrf(gw)

    foreign = {"X-CSRF-Token": token, "Origin": "https://evil.example"}
    cross = {"X-CSRF-Token": token, "Sec-Fetch-Site": "cross-site"}
    same = {"X-CSRF-Token": token, "Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}

    assert put_policy(gw, foreign).status_code == 403
    assert put_policy(gw, cross).status_code == 403
    assert put_policy(gw, same).status_code == 200


def test_csrf_failure_uses_the_error_shape(gw: Gateway) -> None:
    login(gw)

    r = put_policy(gw, {})

    assert r.json()["error"]["code"] == "csrf_failed"


def test_admin_key_writes_need_no_csrf(gw: Gateway) -> None:
    assert put_policy(gw, gw.admin).status_code == 200


def test_logout_ends_the_session(gw: Gateway) -> None:
    login(gw)
    token = csrf(gw)

    assert gw.client.post("/api/auth/logout").status_code == 403  # CSRF applies
    r = gw.client.post("/api/auth/logout", headers={"X-CSRF-Token": token})

    assert r.status_code == 204
    assert "sentinel_session=" in r.headers["set-cookie"]
    assert gw.client.get("/api/logs").status_code == 401


def test_tampered_or_unknown_session_cookie_is_rejected(gw: Gateway) -> None:
    sid = login(gw).cookies["sentinel_session"]

    use_cookie(gw, sid[:-2] + ("AA" if sid[-2:] != "AA" else "BB"))
    assert gw.client.get("/api/logs").status_code == 401


def test_session_and_password_never_reach_the_db_or_logs(
    gw: Gateway, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    login(gw, "wrong")
    sid = login(gw).cookies["sentinel_session"]
    token = csrf(gw)
    put_policy(gw, {"X-CSRF-Token": token})

    stored = gw.db_bytes()
    for secret in (PASSWORD, "wrong", sid, token):
        assert secret.encode() not in stored
        assert secret not in caplog.text


def test_logins_and_policy_changes_are_recorded_with_the_actor(gw: Gateway) -> None:
    login(gw, "wrong")
    login(gw)
    put_policy(gw, {"X-CSRF-Token": csrf(gw)})
    put_policy(gw, gw.admin)

    db = gw.client.app.state.sentinel.db  # type: ignore[attr-defined]
    with db.session() as s:
        events = [(e.event, e.actor.split(":")[0]) for e in s.scalars(select(AuthEvent))]
    assert events == [
        ("login_failed", "anonymous"),
        ("login", "session"),
        ("policy_change", "session"),
        ("policy_change", "admin-key"),
    ]


# ---- Session expiry (store level, fake clock) ---------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def test_sessions_expire_when_idle_and_at_the_absolute_limit(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{(tmp_path / 's.db').as_posix()}")
    db.create_all()
    clock = Clock()
    store = SessionStore(db, idle_s=1800, absolute_s=8 * 3600, clock=clock)

    idle = store.create("admin")
    clock.now += 1801
    assert store.get(idle) is None

    busy = store.create("admin")
    start = clock.now
    while store.get(busy) is not None:  # active every 25 minutes, still capped at 8 hours
        clock.now += 1500
        assert clock.now - start <= 8 * 3600 + 1500
    assert clock.now - start > 8 * 3600

    gone = store.create("admin")
    store.delete(gone)
    assert store.get(gone) is None


# ---- Demo mode ------------------------------------------------------------------------------


@pytest.fixture
def demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Gateway:
    return gateway(tmp_path, monkeypatch, demo_mode=True)


def test_without_demo_mode_anonymous_reads_are_refused(gw: Gateway) -> None:
    for path in ("/api/logs", "/api/stats", "/api/policies"):
        assert gw.client.get(path).status_code == 401


def test_demo_mode_allows_anonymous_reads(demo: Gateway) -> None:
    for path in ("/api/logs", "/api/stats", "/api/policies"):
        assert demo.client.get(path).status_code == 200
    assert demo.client.post("/api/analyze", json={"text": "hi"}).status_code == 200
    assert demo.client.get("/api/auth/session").json()["role"] == "demo"


def test_demo_mode_never_allows_anonymous_writes(demo: Gateway) -> None:
    assert put_policy(demo, {}).status_code == 401
    assert demo.client.get("/api/policies").json()["active"]["name"] == "default"


def test_demo_visitors_never_see_stored_prompt_text(demo: Gateway) -> None:
    demo.chat(f"Email {EMAIL} the report.")  # a tenant request, text stored in development

    item = demo.client.get("/api/logs").json()["items"][0]
    assert item["redacted_prompt"] is None
    admin_item = demo.client.get("/api/logs", headers=demo.admin).json()["items"][0]
    assert admin_item["redacted_prompt"] is not None


def test_demo_analyze_stores_no_text(demo: Gateway) -> None:
    demo.client.post("/api/analyze", json={"text": "a private note about the merger"})

    assert b"merger" not in demo.db_bytes()


def test_demo_reads_are_rate_limited_per_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = gateway(tmp_path, monkeypatch, demo_mode=True, demo_rate_limit_burst=2)

    codes = [gw.client.get("/api/stats").status_code for _ in range(3)]

    assert codes == [200, 200, 429]
    assert gw.client.get("/api/stats", headers=gw.admin).status_code == 200  # admins are exempt
