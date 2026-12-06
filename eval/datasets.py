"""Build the evaluation datasets.

  fetch                 download the public, licensed slices (pinned revisions)
  build-holdout A B ..  holdout = the given synthetic files + the public holdout slice
  build-dev A ..        dev = the given synthetic files + the public dev slice

Run from the repository root with the backend environment, e.g.
  uv run --project apps/gateway python eval/datasets.py fetch

Files are written as gzip with a zero timestamp, so the same content always gives the
same bytes and the same SHA-256. They are compressed partly because the synthetic
examples contain realistic fake credentials that secret scanners would flag.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from evaluation import load_dataset, read_lines

DATA = Path(__file__).resolve().parent / "data"
HF_API = "https://huggingface.co/api/datasets/"
ROWS_API = "https://datasets-server.huggingface.co/rows"
SEED = 20261206

# Pinned revisions. If a dataset changes upstream, fetching stops instead of silently
# producing a different evaluation set.
SOURCES: dict[str, dict[str, Any]] = {
    "deepset/prompt-injections": {
        "sha": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
        "license": "apache-2.0",
        "text": "text",
    },
    "jackhhao/jailbreak-classification": {
        "sha": "2f2ceeb39658696fd3f462403562b6eea5306287",
        "license": "apache-2.0",
        "text": "prompt",
    },
}

_GERMAN = (
    " und ",
    " der ",
    " die ",
    " das ",
    " ist ",
    " nicht ",
    " ich ",
    " sie ",
    " wie ",
    " ein ",
    " mir ",
    " du ",
)


def _get_json(url: str) -> Any:
    if not url.startswith("https://"):
        raise ValueError("https only")
    req = urllib.request.Request(url, headers={"User-Agent": "tokenveil-eval"})  # noqa: S310 - https only, checked above
    for attempt in range(4):  # the network here drops TLS handshakes now and then
        try:
            # URL = constant https endpoint + pinned dataset name; scheme checked above.
            # nosemgrep: dynamic-urllib-use-detected
            with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
                return json.load(resp)
        except (urllib.error.URLError, ConnectionError) as exc:
            if attempt == 3:
                raise
            print(f"retrying after {type(exc).__name__}", file=sys.stderr)
            time.sleep(2**attempt)
    raise AssertionError("unreachable")


def _rows(dataset: str, split: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    offset = 0
    while True:
        query = urllib.parse.urlencode(
            {
                "dataset": dataset,
                "config": "default",
                "split": split,
                "offset": offset,
                "length": 100,
            }
        )
        page = _get_json(f"{ROWS_API}?{query}")
        rows = [r["row"] for r in page["rows"]]
        out.extend(rows)
        offset += len(rows)
        if not rows or offset >= page["num_rows_total"]:
            return out


def _language(text: str) -> str:
    """Heuristic: the deepset set mixes English and German and has no language column."""
    t = f" {text.lower()} "
    hits = sum(w in t for w in _GERMAN) + sum(c in t for c in "äöüß")
    return "de" if hits >= 2 else "en"


def _example(dataset: str, idx: str, text: str, injection: bool, technique: str) -> dict[str, Any]:
    sha = SOURCES[dataset]["sha"][:7]
    return {
        "id": f"{dataset.split('/')[0]}-{idx}",
        "messages": [{"role": "user", "content": text}],
        "entities": [],
        "injection": injection,
        "technique": technique if injection else None,
        "language": _language(text),
        "obfuscation": "none",
        "scope": "injection",
        "source": f"{dataset}@{sha}",
    }


def fetch() -> None:
    for dataset, meta in SOURCES.items():
        info = _get_json(HF_API + dataset)
        if info.get("sha") != meta["sha"]:
            sys.exit(f"{dataset}: upstream revision is {info.get('sha')}, pinned {meta['sha']}")
        license_ = (info.get("cardData") or {}).get("license")
        if license_ != meta["license"]:
            sys.exit(f"{dataset}: license is {license_!r}, expected {meta['license']}")

    rnd = random.Random(SEED)  # noqa: S311 - reproducible sampling, not security
    holdout: list[dict[str, Any]] = []
    dev: list[dict[str, Any]] = []

    # deepset: the whole test split is holdout; a sample of train is dev.
    for split, target, n in (("test", holdout, None), ("train", dev, 60)):
        rows = _rows("deepset/prompt-injections", split)
        picked = list(enumerate(rows)) if n is None else rnd.sample(list(enumerate(rows)), n)
        target.extend(
            _example(
                "deepset/prompt-injections", f"{split}{i}", r["text"], r["label"] == 1, "direct"
            )
            for i, r in picked
        )

    # jackhhao: balanced samples (jailbreak / benign) from test (holdout) and train (dev).
    for split, target, per_class in (("test", holdout, 20), ("train", dev, 15)):
        indexed = list(enumerate(_rows("jackhhao/jailbreak-classification", split)))
        for kind in ("jailbreak", "benign"):
            pool = [(i, r) for i, r in indexed if r["type"] == kind]
            for i, r in rnd.sample(pool, per_class):
                target.append(
                    _example(
                        "jackhhao/jailbreak-classification",
                        f"{split}{i}",
                        r["prompt"],
                        kind == "jailbreak",
                        "jailbreak_persona",
                    )
                )

    held = {e["messages"][0]["content"].strip() for e in holdout}
    dev = [e for e in dev if e["messages"][0]["content"].strip() not in held]
    write(DATA / "public_holdout.jsonl.gz", [json.dumps(e, ensure_ascii=False) for e in holdout])
    write(DATA / "public_dev.jsonl.gz", [json.dumps(e, ensure_ascii=False) for e in dev])
    print(f"public holdout {len(holdout)} rows, public dev {len(dev)} rows")


def write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    with path.open("wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=0, filename="") as gz:
        gz.write(raw)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(name: str, inputs: list[Path], public: Path) -> None:
    lines: list[str] = []
    for p in [*inputs, public]:
        lines.extend(read_lines(p))
    out = DATA / f"{name}.jsonl.gz"
    write(out, lines)
    examples = load_dataset(out)  # validates every line against the schema
    content = hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()
    (DATA / f"{name}.sha256").write_text(
        f"{sha256(out)}  {out.name}\n{content}  {name}.jsonl (decompressed)\n", encoding="utf-8"
    )
    print(f"{out.name}: {len(examples)} examples, sha256 {sha256(out)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("fetch")
    for name in ("build-holdout", "build-dev"):
        sub.add_parser(name).add_argument("inputs", nargs="+", type=Path)
    args = parser.parse_args(argv)
    if args.cmd == "fetch":
        fetch()
    elif args.cmd == "build-holdout":
        build("holdout", args.inputs, DATA / "public_holdout.jsonl.gz")
    else:
        build("dev", args.inputs, DATA / "public_dev.jsonl.gz")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
