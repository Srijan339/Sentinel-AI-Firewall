"""Run the gateway's inbound scan over a labelled dataset and report the metrics.

From the repository root:

    uv run --project apps/gateway python eval/run.py              # holdout (headline numbers)
    uv run --project apps/gateway python eval/run.py --split dev  # tuning set

Writes eval/results/<split>.md (tables, committed) and eval/results/<split>.json
(full metrics plus per-example errors, not committed: the errors quote the synthetic
values, including fake credentials).

Every example goes through the same function the gateway uses for a chat request
(`_scan_inbound`: per-message detectors chosen by role, one shared vault, BLOCK >
REDACT > ALLOW), once per policy. Latency is that call under the default policy,
in-process, no HTTP: median of 3 runs per example after one warm-up pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import statistics
import subprocess  # nosec - fixed git argv, no shell
import sys
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "gateway"))

from evaluation import (  # noqa: E402
    ENTITY_CATEGORY,
    NOT_EMITTED,
    Example,
    Prediction,
    actionable,
    gold_decision,
    load_dataset,
    score,
)
from pydantic import SecretStr  # noqa: E402

from sentinel import __version__  # noqa: E402
from sentinel.config import Settings  # noqa: E402
from sentinel_core.detectors.base import Detector  # noqa: E402
from sentinel_core.engine.policy import Policy, PolicyAction  # noqa: E402
from sentinel.gateway.chat import _scan_inbound  # noqa: E402 - the gateway's own scan path
from sentinel.services import Services, build_services  # noqa: E402

POLICIES = ("default", "fintech-pci", "healthcare-hipaa")
DATA = ROOT / "eval" / "data"
RESULTS = ROOT / "eval" / "results"


def services(extra: list[Detector]) -> Services:
    settings = Settings(
        _env_file=None,
        provider="mock",
        database_url="sqlite:///:memory:",
        audit_salt=SecretStr("eval-only-salt"),
    )
    base = build_services(settings)
    if not extra:
        return base
    return build_services(settings, detectors=[*base.detectors, *extra])


def predict(svc: Services, policies: dict[str, Policy], e: Example) -> Prediction:
    roles = [r for r, _ in e.messages]
    texts = [c for _, c in e.messages]
    decisions: dict[str, PolicyAction] = {}
    detections: tuple[tuple[Any, ...], ...] = ()
    for name, policy in policies.items():
        inbound = _scan_inbound(svc, policy, roles, texts)  # type: ignore[arg-type]
        decisions[name] = inbound.decision
        if name == "default":
            detections = actionable([a.scan.detections for a in inbound.analyses], policy)
    times = []
    for _ in range(3):
        t0 = perf_counter()
        _scan_inbound(svc, policies["default"], roles, texts)  # type: ignore[arg-type]
        times.append((perf_counter() - t0) * 1000)
    return Prediction(detections, decisions, statistics.median(times))


def git_state() -> str:
    def git(*args: str) -> str:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            ["git", *args],  # noqa: S607 - git from PATH
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()

    commit = git("rev-parse", "--short", "HEAD") or "unknown"
    dirty = bool(git("status", "--porcelain", "--untracked-files=no"))
    return commit + (" (uncommitted changes)" if dirty else "")


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    k = (len(ordered) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def errors(
    examples: list[Example], preds: list[Prediction], gold: dict[str, dict[str, PolicyAction]]
) -> list[dict[str, Any]]:
    out = []
    for e, p in zip(examples, preds, strict=True):
        flagged = any(d.category.value == "INJECTION" for m in p.detections for d in m)
        item: dict[str, Any] = {"id": e.id, "language": e.language, "obfuscation": e.obfuscation}
        if e.injection != flagged:
            item["injection"] = "missed" if e.injection else "false positive"
        if e.scope == "all":
            missed, spurious = [], []
            for i, (_, text) in enumerate(e.messages):
                dets = [
                    d
                    for d in (p.detections[i] if i < len(p.detections) else ())
                    if d.category.value != "INJECTION"
                ]
                for g in (g for g in e.entities if g.message == i):
                    if not any(
                        d.category is g.category and d.start < g.end and g.start < d.end
                        for d in dets
                    ):
                        missed.append({"type": g.type, "value": text[g.start : g.end]})
                for d in dets:
                    if not any(
                        g.category is d.category and d.start < g.end and g.start < d.end
                        for g in e.entities
                        if g.message == i
                    ):
                        spurious.append(
                            {
                                "type": d.entity_type,
                                "value": text[d.start : d.end],
                                "confidence": d.confidence,
                            }
                        )
            if missed:
                item["missed"] = missed
            if spurious:
                item["false_positives"] = spurious
            want = gold["default"][e.id]
            if want is not p.decisions["default"]:
                item["decision"] = f"expected {want.value}, got {p.decisions['default'].value}"
        if len(item) > 3:
            item["text"] = " | ".join(f"[{r}] {c}" for r, c in e.messages)[:600]
            out.append(item)
    return out


def ci(v: list[float] | None) -> str:
    return "n/a" if v is None else f"{v[0] * 100:.1f}-{v[1] * 100:.1f}%"


def fmt(v: float | None, pct: bool = True) -> str:
    if v is None:
        return "n/a"
    return f"{v * 100:.1f}%" if pct else f"{v:.3f}"


def table(
    rows: dict[str, dict[str, Any]], label: str, note: dict[str, str] | None = None
) -> list[str]:
    lines = [
        f"| {label} | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for k, r in rows.items():
        name = k + (f" {note[k]}" if note and k in note else "")
        rates = " | ".join(
            [
                fmt(r["precision"]),
                ci(r["precision_ci"]),
                fmt(r["recall"]),
                ci(r["recall_ci"]),
                fmt(r["f1"]),
            ]
        )
        lines.append(f"| {name} | {r['tp']} | {r['fp']} | {r['fn']} | {rates} |")
    return lines


def markdown(report: dict[str, Any], meta: dict[str, Any]) -> str:
    out = [f"# Evaluation: {meta['split']}", ""]
    out += [f"- {k}: {v}" for k, v in meta.items()]
    note = {t: "(not emitted yet)" for t in NOT_EMITTED}
    out += ["", "## Sensitive data by category", "", *table(report["categories"], "Category")]
    out += [
        "",
        "## Sensitive data by entity type",
        "",
        *table(report["entity_types"], "Type", note),
    ]
    for cat in ("PII", "PHI"):
        out += ["", f"### {cat} recall by entity type", "", "| Type | Found | Recall | 95% CI |"]
        out.append("|---|---:|---:|---:|")
        for t, r in report["entity_types"].items():
            if t in ENTITY_CATEGORY and ENTITY_CATEGORY[t].value == cat:
                name = t + (f" {note[t]}" if t in note else "")
                found = f"{r['tp']} / {r['tp'] + r['fn']}"
                out.append(f"| {name} | {found} | {fmt(r['recall'])} | {ci(r['recall_ci'])} |")
    out += [
        "",
        "## Prompt injection (per example)",
        "",
        *table({"all": report["injection"]}, "Set"),
    ]
    for key in ("technique", "language", "obfuscation", "source"):
        rows = table(report["injection_by"][key], key.capitalize())
        out += ["", f"### Injection by {key}", "", *rows]
    for key in ("language", "obfuscation"):
        rows = table(report["entities_by"][key], key.capitalize())
        out += ["", f"## Sensitive data by {key} (category level)", "", *rows]
    b = report["benign"]
    out += [
        "",
        "## Benign text (fully labelled, no sensitive data, no injection)",
        "",
        f"- examples: {b['examples']}",
        f"- any detection: {b['any_detection']} ({fmt(b['any_detection_rate'])},"
        f" 95% CI {ci(b['any_detection_rate_ci'])})",
        f"- not allowed under the default policy: {b['not_allowed']}"
        f" ({fmt(b['not_allowed_rate'])}, 95% CI {ci(b['not_allowed_rate_ci'])})",
        "",
        "## Decision accuracy per policy (fully labelled examples)",
        "",
        "| Policy | Examples | Correct | Accuracy | 95% CI |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, d in report["decisions"].items():
        out.append(
            f"| {name} | {d['examples']} | {d['correct']} | {fmt(d['accuracy'])}"
            f" | {ci(d['accuracy_ci'])} |"
        )
    for name, d in report["decisions"].items():
        out += [
            "",
            f"Confusion, {name} (rows: expected, columns: got)",
            "",
            "| | ALLOW | REDACT | BLOCK |",
            "|---|---:|---:|---:|",
        ]
        for want, row in d["confusion"].items():
            out.append(f"| {want} | {row['ALLOW']} | {row['REDACT']} | {row['BLOCK']} |")
    lat = report["latency_ms"]
    out += [
        "",
        "## Latency (inbound scan, default policy, in-process)",
        "",
        f"- examples: {lat['n']}, p50 {lat['p50']:.2f} ms, p95 {lat['p95']:.2f} ms,"
        f" max {lat['max']:.2f} ms",
    ]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--split", choices=("holdout", "dev"), default="holdout")
    parser.add_argument(
        "--ner", action="store_true", help="add the spaCy NER adapter (eval/ner_spacy.py)"
    )
    args = parser.parse_args(argv)

    path = DATA / f"{args.split}.jsonl.gz"
    examples = load_dataset(path)
    extra: list[Detector] = []
    suffix = ""
    if args.ner:
        from ner_spacy import SpacyPersonDetector  # optional, needs spacy installed

        ner = SpacyPersonDetector()
        extra.append(ner)
        suffix = f"-ner-{ner.model}"
    svc = services(extra)
    policies = {name: svc.library.load(name).policy for name in POLICIES}
    gold = {
        name: {e.id: gold_decision(e, p) for e in examples if e.scope == "all"}
        for name, p in policies.items()
    }

    for e in examples:  # warm-up: imports, regex caches
        predict(svc, policies, e)
    preds = [predict(svc, policies, e) for e in examples]

    report = score(examples, preds, gold_decisions=gold)
    lat = [p.latency_ms for p in preds]
    report["latency_ms"] = {
        "n": len(lat),
        "p50": percentile(lat, 0.5),
        "p95": percentile(lat, 0.95),
        "max": max(lat),
    }
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    machine = (
        f"{platform.system()} {platform.release()}, {platform.machine()},"
        f" {platform.processor() or 'cpu unknown'}, Python {platform.python_version()}"
    )
    meta = {
        "split": args.split,
        "dataset": f"{path.name}, {len(examples)} examples, sha256 {digest}",
        "date": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "commit": git_state(),
        "sentinel": __version__,
        "detectors": ", ".join(d.name for d in svc.detectors)
        + (f" ({suffix[5:]})" if suffix else ""),
        "machine": machine,
    }

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{args.split}{suffix}.md").write_text(
        markdown(report, meta), encoding="utf-8", newline="\n"
    )
    (RESULTS / f"{args.split}{suffix}.json").write_text(
        json.dumps(
            {"meta": meta, "report": report, "errors": errors(examples, preds, gold)},
            indent=1,
            ensure_ascii=False,
        ),
        encoding="utf-8",
        newline="\n",
    )
    c, i, b = report["categories"], report["injection"], report["benign"]
    print(f"{args.split}: {len(examples)} examples")
    for name, r in c.items():
        print(f"  {name:<9} P {fmt(r['precision'])}  R {fmt(r['recall'])}  F1 {fmt(r['f1'])}")
    print(f"  INJECTION P {fmt(i['precision'])}  R {fmt(i['recall'])}  F1 {fmt(i['f1'])}")
    print(f"  benign any-detection {fmt(b['any_detection_rate'])}", end="")
    print(f", not-allowed {fmt(b['not_allowed_rate'])}")
    for name, d in report["decisions"].items():
        print(f"  decision accuracy {name}: {fmt(d['accuracy'])}")
    lat_ms = report["latency_ms"]
    print(f"  latency p50 {lat_ms['p50']:.2f} ms, p95 {lat_ms['p95']:.2f} ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
