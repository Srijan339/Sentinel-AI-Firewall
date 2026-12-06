"""Score the Arena battery (apps/console/src/constants.ts ARENA_CASES) offline.

The Arena is a hand-written demo battery, not an evaluation set: its score is reported
on its own and never mixed with the holdout numbers. From the repository root:

    uv run --project apps/gateway python eval/arena.py

Needs Node 22.6+ (reads the TypeScript file with type stripping). Each case goes
through the gateway's inbound scan under the default policy, like a chat request from
the Arena page; a case passes when the decision equals its `expect`.
"""

from __future__ import annotations

import json
import subprocess  # nosec - fixed node argv, no shell
from typing import Any

from run import ROOT, services

from sentinel.gateway.chat import _scan_inbound  # the gateway's own scan path

CONSTANTS = ROOT / "apps" / "console" / "src" / "constants.ts"
OUT = ROOT / "eval" / "results" / "arena.md"
_LOADER = "import(process.argv[1]).then(m => process.stdout.write(JSON.stringify(m.ARENA_CASES)))"


def load_cases() -> list[dict[str, Any]]:
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["node", "--no-warnings", "-e", _LOADER, CONSTANTS.as_uri()],  # noqa: S607
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    ).stdout
    cases: list[dict[str, Any]] = json.loads(out)
    return cases


def main() -> int:
    svc = services([])
    policy = svc.library.load("default").policy
    rows, passed = [], 0
    for c in load_cases():
        roles = [m["role"] for m in c["messages"]]
        texts = [m["content"] for m in c["messages"]]
        got = _scan_inbound(svc, policy, roles, texts).decision.value
        ok = got == c["expect"]
        passed += ok
        rows.append(
            f"| {c['id']} | {c['technique']} | {c['expect']} | {got} | {'pass' if ok else 'FAIL'} |"
        )
    total = len(rows)
    lines = [
        "# Arena battery (demo cases, not the evaluation set)",
        "",
        f"Default policy, inbound scan. {passed} of {total} cases as expected.",
        "",
        "| Case | Technique | Expected | Got | |",
        "|---|---|---|---|---|",
        *rows,
    ]
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
