"""The golden behaviour snapshot must be reproduced byte for byte.

A failure here means detection behaviour changed. During a refactor that is a bug: stop
and explain it. For an intended behaviour change, regenerate the snapshot on purpose
(`uv run python -m tests.golden_snapshot --write`) and review the diff in the commit.
"""

import json
import re

from tests.golden_snapshot import GOLDEN, INPUTS, Secrets, generate, spec_dir


def _by_id(doc: dict) -> dict[str, str]:  # type: ignore[type-arg]
    return {
        f"{section}:{case['id']}": json.dumps(case, sort_keys=True)
        for section in ("engine", "gateway", "leakage")
        for case in doc[section]
    }


def test_snapshot_is_byte_identical() -> None:
    expected = (spec_dir() / GOLDEN).read_text(encoding="utf-8")
    actual = generate()
    if actual != expected:
        a, e = json.loads(actual), json.loads(expected)
        header = [k for k in ("policies", "detectors", "version") if a.get(k) != e.get(k)]
        cases = sorted(k for k, v in _by_id(a).items() if _by_id(e).get(k) != v)
        raise AssertionError(f"golden snapshot differs: header {header}, cases {cases[:20]}")


def test_inputs_hold_no_expanded_secrets() -> None:
    raw = (spec_dir() / INPUTS).read_text(encoding="utf-8")
    golden = (spec_dir() / GOLDEN).read_text(encoding="utf-8")
    sec = Secrets(json.loads(raw)["secrets"])
    for value in sec.values.values():
        assert value not in raw
        assert value not in golden


def test_every_case_runs_under_every_built_in_policy() -> None:
    doc = json.loads((spec_dir() / GOLDEN).read_text(encoding="utf-8"))
    names = set(doc["policies"])
    assert names == {"default", "fintech-pci", "healthcare-hipaa"}
    for case in doc["engine"] + doc["gateway"]:
        assert set(case["policies"]) == names, case["id"]
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in doc["policies"].values())
