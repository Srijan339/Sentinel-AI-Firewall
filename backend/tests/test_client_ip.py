"""Client IP for per-client rate limits: X-Forwarded-For is believed only when the
socket peer is a configured trusted proxy (SENTINEL_TRUSTED_PROXIES)."""

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sentinel.auth.clientip import parse_networks, resolve_client_ip
from sentinel.config import Settings
from tests.gateway_helpers import make_gateway

PROXY = parse_networks(["10.0.0.0/8", "fd00::/8"])


@pytest.mark.parametrize(
    ("peer", "forwarded", "trusted", "expected"),
    [
        # No trusted proxies: the header is ignored, whatever it says.
        ("203.0.113.7", ["198.51.100.1"], [], "203.0.113.7"),
        # An untrusted peer cannot spoof its address.
        ("203.0.113.7", ["198.51.100.1"], PROXY, "203.0.113.7"),
        # A trusted proxy's header is used.
        ("10.0.0.1", ["198.51.100.1"], PROXY, "198.51.100.1"),
        # The client can prepend anything; the rightmost untrusted entry wins.
        ("10.0.0.1", ["1.1.1.1, 198.51.100.1"], PROXY, "198.51.100.1"),
        # Chains of trusted proxies are skipped from the right.
        ("10.0.0.1", ["198.51.100.1, 10.0.0.2, 10.9.9.9"], PROXY, "198.51.100.1"),
        # Several header lines count as one list, in order.
        ("10.0.0.1", ["1.1.1.1", "198.51.100.1"], PROXY, "198.51.100.1"),
        # Garbage where the client address should be: fall back to the peer.
        ("10.0.0.1", ["198.51.100.1, not-an-ip"], PROXY, "10.0.0.1"),
        ("10.0.0.1", [""], PROXY, "10.0.0.1"),
        ("10.0.0.1", [], PROXY, "10.0.0.1"),
        # IPv6, with and without brackets or zone ids normalised.
        ("fd00::1", ["2001:db8::5"], PROXY, "2001:db8::5"),
        # A peer that is not an IP (e.g. a unix socket) is never trusted.
        ("testclient", ["198.51.100.1"], PROXY, "testclient"),
    ],
)
def test_resolve_client_ip(
    peer: str, forwarded: list[str], trusted: list[object], expected: str
) -> None:
    assert resolve_client_ip(peer, forwarded, trusted) == expected  # type: ignore[arg-type]


def test_overlong_forwarded_headers_are_ignored() -> None:
    header = ", ".join(["198.51.100.1"] * 200)

    assert resolve_client_ip("10.0.0.1", [header], PROXY) == "10.0.0.1"


def test_trusted_proxies_setting_is_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_TRUSTED_PROXIES", '["10.0.0.0/8", "127.0.0.1"]')
    assert [str(n) for n in Settings(_env_file=None).trusted_proxy_networks] == [
        "10.0.0.0/8",
        "127.0.0.1/32",
    ]

    monkeypatch.setenv("SENTINEL_TRUSTED_PROXIES", '["10.0.0.0/33"]')
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


# ---- Through the app: the demo rate limit cannot be dodged by spoofing ---------------------


def demo_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, peer: str, **overrides: Any
) -> TestClient:
    gw = make_gateway(tmp_path, monkeypatch, demo_mode=True, demo_rate_limit_burst=2, **overrides)
    return TestClient(gw.client.app, client=(peer, 50000))


def test_spoofed_forwarded_for_does_not_reset_the_demo_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = demo_client(tmp_path, monkeypatch, "203.0.113.7")

    codes = [
        client.get("/api/stats", headers={"X-Forwarded-For": f"198.51.100.{i}"}).status_code
        for i in range(3)
    ]

    assert codes == [200, 200, 429]


def test_behind_a_trusted_proxy_each_client_gets_its_own_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = demo_client(tmp_path, monkeypatch, "10.0.0.1", trusted_proxies=["10.0.0.0/8"])

    def get(ip: str) -> int:
        return client.get("/api/stats", headers={"X-Forwarded-For": ip}).status_code

    assert [get("198.51.100.1") for _ in range(3)] == [200, 200, 429]
    assert get("198.51.100.2") == 200  # a different client behind the same proxy
    # Prepending a fake address does not escape the limit of the real one.
    assert get("1.2.3.4, 198.51.100.1") == 429


def test_login_limit_uses_the_same_client_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pydantic import SecretStr

    from sentinel.auth.passwords import hash_password

    gw = make_gateway(
        tmp_path,
        monkeypatch,
        admin_password_hash=SecretStr(hash_password("pw-for-tests-only", log_n=10)),
        login_rate_limit_burst=1,
    )
    client = TestClient(gw.client.app, client=("203.0.113.7", 50000))

    def attempt(ip: str) -> int:
        return client.post(
            "/api/auth/login", json={"password": "wrong"}, headers={"X-Forwarded-For": ip}
        ).status_code

    assert [attempt("198.51.100.1"), attempt("198.51.100.2")] == [401, 429]
