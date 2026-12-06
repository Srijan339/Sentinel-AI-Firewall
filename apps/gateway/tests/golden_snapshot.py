"""Golden behaviour snapshot: run the engine on spec/vectors/inputs-v1.json and record
every output (detections, spans, confidences, risk, decisions, redacted and restored
text) for every built-in policy.

The committed snapshot is spec/vectors/golden-v1.json. `tests/test_golden.py` regenerates
it in memory and requires the bytes to be identical, so any change in detection
behaviour, however small, fails the suite until it is explained and the snapshot is
deliberately regenerated:

    uv run python -m tests.golden_snapshot --write     # from the gateway directory

Inputs are synthetic. Secret-shaped values are written as {{secret:NAME}} placeholders
and expanded at run time (see spec/README.md), so neither file holds anything a secret
scanner would flag; outputs put the placeholders back before they are written.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from pydantic import SecretStr
from sentinel_core.detectors.base import Detection
from sentinel_core.engine.leakage import system_prompt_leaks
from sentinel_core.engine.pipeline import Analysis, analyze
from sentinel_core.engine.redactor import Vault, restore

from sentinel.config import Settings
from sentinel.gateway.chat import _scan_inbound  # the gateway's own inbound path
from sentinel.services import Services, build_services

_PLACEHOLDER = re.compile(r"\{\{secret:([A-Z_]+)\}\}")


def spec_dir() -> Path:
    """The repository's spec/vectors directory, found by walking up from this file."""
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "spec" / "vectors"
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError("spec/vectors not found above " + str(Path(__file__)))


INPUTS = "inputs-v1.json"
GOLDEN = "golden-v1.json"


class Secrets:
    """Expands {{secret:NAME}} placeholders and masks the values back in outputs."""

    def __init__(self, table: dict[str, Any]) -> None:
        pool: str = table["_pool"]
        self.values: dict[str, str] = {}
        for name, parts in table.items():
            if name.startswith("_"):
                continue
            out = []
            for part in parts:
                if isinstance(part, str):
                    out.append(part)
                else:
                    n, p = part[0], part[1] if len(part) > 1 else pool
                    out.append((p * (n // len(p) + 1))[:n])
            self.values[name] = "".join(out)

    def expand(self, text: str) -> str:
        return _PLACEHOLDER.sub(lambda m: self.values[m.group(1)], text)

    def mask(self, text: str | None) -> str | None:
        if text is None:
            return None
        # Longest first, so a value that contains another is masked whole.
        for name, value in sorted(self.values.items(), key=lambda kv: -len(kv[1])):
            text = text.replace(value, "{{secret:" + name + "}}")
        return text


def _services() -> Services:
    settings = Settings(
        _env_file=None,
        provider="mock",
        database_url="sqlite:///:memory:",
        audit_salt=SecretStr("golden-snapshot-salt"),
    )
    return build_services(settings)


def _detection(d: Detection, text: str, sec: Secrets) -> dict[str, Any]:
    return {
        "category": str(d.category),
        "entity_type": d.entity_type,
        "start": d.start,
        "end": d.end,
        "text": sec.mask(text[d.start : d.end]),
        "confidence": d.confidence,
        "detector": d.detector,
    }


def _analysis(a: Analysis, text: str, vault: Vault, sec: Secrets) -> dict[str, Any]:
    dets = list(a.scan.detections)
    index = {id(d): i for i, d in enumerate(dets)}
    return {
        "normalized": sec.mask(a.scan.normalized),
        "detections": [_detection(d, text, sec) for d in dets],
        "errors": [{"detector": e.detector, "error": e.error} for e in a.scan.errors],
        "risk": {
            "score": a.risk.score,
            "level": str(a.risk.level),
            "data_score": a.risk.data_score,
            "injection_score": a.risk.injection_score,
        },
        "decision": {
            "action": str(a.decision.action),
            "reasons": [sec.mask(r) for r in a.decision.reasons],
            "redact": [index[id(d)] for d in a.decision.redact],
            "triggered": [index[id(d)] for d in a.decision.triggered],
        },
        "sanitized_text": sec.mask(a.sanitized_text),
        "restored_text": (
            None if a.sanitized_text is None else sec.mask(restore(a.sanitized_text, vault))
        ),
    }


def build(inputs: dict[str, Any]) -> dict[str, Any]:
    sec = Secrets(inputs["secrets"])
    svc = _services()
    names = svc.library.names()
    policies = {name: svc.library.load(name) for name in names}

    engine = []
    for case in inputs["engine"]:
        text = sec.expand(case["text"])
        per_policy = {}
        for name, active in policies.items():
            vault = Vault()
            a = analyze(text, active.policy, svc.detectors, vault)
            per_policy[name] = _analysis(a, text, vault, sec)
        engine.append({"id": case["id"], "policies": per_policy})

    gateway = []
    for case in inputs["gateway"]:
        roles = [m["role"] for m in case["messages"]]
        texts = [sec.expand(m["content"]) for m in case["messages"]]
        per_policy = {}
        for name, active in policies.items():
            inbound = _scan_inbound(svc, active.policy, roles, texts)
            per_policy[name] = {
                "decision": str(inbound.decision),
                "messages": [
                    _analysis(a, t, inbound.vault, sec)
                    for a, t in zip(inbound.analyses, texts, strict=True)
                ],
                "tokens": sorted(inbound.vault.issued_tokens()),
            }
        gateway.append({"id": case["id"], "policies": per_policy})

    leakage = []
    for case in inputs["leakage"]:
        reply = case["reply"]
        hits = system_prompt_leaks(reply, case["system_prompts"])
        leakage.append({"id": case["id"], "detections": [_detection(d, reply, sec) for d in hits]})

    return {
        "spec": "sentinel-golden",
        "version": 1,
        "inputs": INPUTS,
        "policies": {
            name: hashlib.sha256(active.yaml.encode("utf-8")).hexdigest()
            for name, active in policies.items()
        },
        "detectors": [d.name for d in svc.detectors],
        "engine": engine,
        "gateway": gateway,
        "leakage": leakage,
    }


def render(snapshot: dict[str, Any]) -> str:
    # ASCII-only output: every non-ASCII or invisible character is a visible \u escape,
    # so the file survives any editor and the comparison is byte-exact.
    return json.dumps(snapshot, ensure_ascii=True, indent=1) + "\n"


def generate() -> str:
    inputs = json.loads((spec_dir() / INPUTS).read_text(encoding="utf-8"))
    return render(build(inputs))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="overwrite the committed snapshot")
    args = parser.parse_args(argv)
    out = generate()
    path = spec_dir() / GOLDEN
    if args.write:
        path.write_text(out, encoding="utf-8", newline="\n")
        print(f"wrote {path} ({len(out.encode())} bytes)")
        return 0
    same = path.exists() and path.read_text(encoding="utf-8") == out
    print("identical" if same else "DIFFERENT")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
