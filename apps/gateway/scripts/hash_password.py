"""Create the scrypt hash for TOKENVEIL_ADMIN_PASSWORD_HASH (dashboard login).

Usage (from apps/gateway/):
  uv run python scripts/hash_password.py

The password is read without echo and never printed or stored; only the hash is.
"""

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel.auth.passwords import hash_password

MIN_LENGTH = 12


def main(argv: list[str] | None = None) -> int:
    password = getpass.getpass("Admin password: ")
    if len(password) < MIN_LENGTH:
        print(f"Use at least {MIN_LENGTH} characters.", file=sys.stderr)
        return 2
    if getpass.getpass("Repeat: ") != password:
        print("The passwords do not match.", file=sys.stderr)
        return 2
    print(f"TOKENVEIL_ADMIN_PASSWORD_HASH={hash_password(password)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
