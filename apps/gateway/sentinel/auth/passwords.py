"""Admin password hashing with scrypt from the standard library (an OWASP-accepted
password hash; no extra dependency).

Format: scrypt$<log2 N>$<r>$<p>$<salt, urlsafe base64>$<key, urlsafe base64>
Only the hash is configured (TOKENVEIL_ADMIN_PASSWORD_HASH); the password never is.
Create one with: uv run python scripts/hash_password.py
"""

import base64
import binascii
import hashlib
import hmac
import secrets

DEFAULT_LOG_N = 17  # N = 131072, r = 8, p = 1: 128 MiB, OWASP's scrypt recommendation
_R, _P, _KEY_LEN = 8, 1, 32
_MAXMEM = 512 * 1024 * 1024


def hash_password(password: str, *, log_n: int = DEFAULT_LOG_N) -> str:
    salt = secrets.token_bytes(16)
    key = _derive(password, salt, log_n, _R, _P, _KEY_LEN)
    return f"scrypt${log_n}${_R}${_P}${_b64(salt)}${_b64(key)}"


def _parse(encoded: str) -> tuple[int, int, int, bytes, bytes] | None:
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return None
    try:
        log_n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4] + "=" * (-len(parts[4]) % 4))
        key = base64.urlsafe_b64decode(parts[5] + "=" * (-len(parts[5]) % 4))
    except (ValueError, binascii.Error):
        return None
    # Bounds keep a bad configuration from turning verification into a memory bomb.
    if not (10 <= log_n <= 20 and 1 <= r <= 16 and 1 <= p <= 4):
        return None
    if len(salt) < 16 or not 16 <= len(key) <= 64:
        return None
    return log_n, r, p, salt, key


def is_valid_hash(encoded: str) -> bool:
    return _parse(encoded) is not None


def verify_password(password: str, encoded: str) -> bool:
    parsed = _parse(encoded)
    if parsed is None:
        return False
    log_n, r, p, salt, expected = parsed
    actual = _derive(password, salt, log_n, r, p, len(expected))
    return hmac.compare_digest(actual, expected)


def _derive(password: str, salt: bytes, log_n: int, r: int, p: int, length: int) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=1 << log_n, r=r, p=p, maxmem=_MAXMEM, dklen=length
    )


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
