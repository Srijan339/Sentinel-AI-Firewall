"""Policies may only name registered entity types, so every type a detector can emit
must be registered, under the category the detector gives it."""

import json

from sentinel_core.detectors.registry import ENTITY_CATEGORIES
from sentinel_core.engine.normalize import normalize

from sentinel.config import Settings
from sentinel.services import detectors_for
from tests.golden_snapshot import INPUTS, Secrets, spec_dir


def test_every_emitted_entity_type_is_registered_with_its_category() -> None:
    inputs = json.loads((spec_dir() / INPUTS).read_text(encoding="utf-8"))
    sec = Secrets(inputs["secrets"])
    texts = [sec.expand(c["text"]) for c in inputs["engine"]] + [
        sec.expand(m["content"]) for c in inputs["gateway"] for m in c["messages"]
    ]
    seen: dict[str, str] = {}
    for detector in detectors_for(Settings(_env_file=None)):
        for text in texts:
            for d in detector.detect(normalize(text).text):
                assert d.entity_type in ENTITY_CATEGORIES, d.entity_type
                assert ENTITY_CATEGORIES[d.entity_type] is d.category, d.entity_type
                seen[d.entity_type] = d.detector
    # The vectors exercise most of the registry; this guards the check itself.
    assert len(seen) >= 25
