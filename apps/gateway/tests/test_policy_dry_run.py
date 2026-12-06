"""POST /api/policies/dry-run: validate a YAML policy and evaluate it against a sample
prompt without saving anything. Public in demo mode; PUT stays admin-only."""

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

from sentinel.store.models import AuditEvent, PolicyChange
from tests.gateway_helpers import CARD, Gateway, make_gateway

BLOCK_CARDS = """
name: block-cards
description: Block payment card numbers.
version: 3
risk_threshold: LOW
on_detector_error: BLOCK
categories:
  PII:       {action: REDACT, min_confidence: 0.6}
  PHI:       {action: REDACT, min_confidence: 0.6}
  FINANCIAL: {action: BLOCK,  min_confidence: 0.6}
  SECRET:    {action: BLOCK,  min_confidence: 0.6}
  INJECTION: {action: BLOCK,  min_confidence: 0.6}
"""


@pytest.fixture
def gw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Gateway:
    return make_gateway(tmp_path, monkeypatch)


def dry_run(gw: Gateway, yaml: str, prompt: str, headers: dict[str, str] | None = None) -> Any:
    return gw.client.post(
        "/api/policies/dry-run", json={"yaml": yaml, "prompt": prompt}, headers=headers or {}
    )


def count(gw: Gateway, model: type) -> int:
    db = gw.client.app.state.sentinel.db  # type: ignore[attr-defined]
    with db.session() as s:
        return s.scalar(select(func.count()).select_from(model)) or 0


def test_dry_run_compares_the_draft_with_the_active_policy(gw: Gateway) -> None:
    r = dry_run(gw, BLOCK_CARDS, f"Charge card {CARD} please", gw.admin)

    assert r.status_code == 200
    data = r.json()
    assert data["valid"] is True
    assert data["policy"] == {"name": "block-cards", "version": 3}
    assert data["draft"]["decision"] == "BLOCK"
    assert data["active"]["decision"] == "REDACT"  # the default policy redacts cards
    assert data["active"]["policy"] == "default"
    assert data["draft"]["sanitized_text"] is None  # a blocked prompt has no sanitized text
    assert "<CARD_1>" in data["active"]["sanitized_text"]
    assert CARD not in str(data["draft"]["detections"])


def test_dry_run_changes_and_stores_nothing(gw: Gateway) -> None:
    dry_run(gw, BLOCK_CARDS, f"secret plan Zebra-42 {CARD}", gw.admin)

    assert gw.client.get("/api/policies", headers=gw.admin).json()["active"]["name"] == "default"
    assert count(gw, PolicyChange) == 0
    assert count(gw, AuditEvent) == 0
    assert b"Zebra-42" not in gw.db_bytes()


@pytest.mark.parametrize(
    "bad",
    [
        "name: [unclosed",
        "name: x\nversion: 1\nrisk_threshold: EXTREME\n",
        "just a string",
    ],
)
def test_invalid_policies_get_a_422_with_the_reason(gw: Gateway, bad: str) -> None:
    r = dry_run(gw, bad, "hello", gw.admin)

    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_policy"
    assert r.json()["error"]["message"]


def test_dry_run_is_public_in_demo_mode_but_put_is_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    demo = make_gateway(tmp_path, monkeypatch, demo_mode=True)

    assert dry_run(demo, BLOCK_CARDS, "hello").status_code == 200
    assert demo.client.put("/api/policies", json={"yaml": BLOCK_CARDS}).status_code == 401


def test_dry_run_needs_auth_without_demo_mode(gw: Gateway) -> None:
    assert dry_run(gw, BLOCK_CARDS, "hello").status_code == 401


def test_dry_run_limits_input_size(gw: Gateway) -> None:
    assert dry_run(gw, BLOCK_CARDS, "x" * 20_001, gw.admin).status_code == 422
    assert dry_run(gw, "#" * 64_001, "hello", gw.admin).status_code == 422
