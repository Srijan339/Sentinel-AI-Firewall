"""Create, list and revoke tenant API keys.

Usage (from apps/gateway/):
  uv run python scripts/manage_keys.py create --tenant acme --name ci
  uv run python scripts/manage_keys.py list
  uv run python scripts/manage_keys.py revoke <key_id>

The full key is printed once, at creation. Only its SHA-256 hash is stored.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel.auth.keys import KeyStore
from sentinel.config import get_settings
from sentinel.store.db import Database


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create")
    create.add_argument("--tenant", required=True)
    create.add_argument("--name", default="default")
    sub.add_parser("list")
    revoke = sub.add_parser("revoke")
    revoke.add_argument("key_id")
    args = parser.parse_args(argv)

    db = Database(get_settings().database_url)
    db.create_all()
    keys = KeyStore(db)

    if args.command == "create":
        issued = keys.create(tenant=args.tenant, name=args.name)
        print(f"key_id: {issued.key_id}\ntenant: {issued.tenant}")
        print(f"api key (shown once, store it now): {issued.key}")
    elif args.command == "list":
        for k in keys.list():
            state = f"revoked {k.revoked_at:%Y-%m-%d}" if k.revoked_at else "active"
            print(f"{k.key_id}  {k.tenant:<20} {k.name:<20} {state}")
    elif not keys.revoke(args.key_id):
        print(f"no such key: {args.key_id}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
