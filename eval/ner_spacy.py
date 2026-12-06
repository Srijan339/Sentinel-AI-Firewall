"""Optional spaCy person-name detector, for measuring NER off vs on (`run.py --ner`).

Not a project dependency. Run it in a throwaway environment, for example:

    uv run --project apps/gateway --with spacy --with <model wheel> python eval/run.py --ner

The model is chosen with TOKENVEIL_EVAL_SPACY_MODEL (the old name SENTINEL_EVAL_SPACY_MODEL
still works; default en_core_web_sm). spaCy gives no per-entity score, so every PERSON /
PER span gets a fixed confidence of 0.7: above the default policy's PII threshold (0.6),
so a found name is acted on.
"""

from __future__ import annotations

import os
from typing import Any

from tokenveil.detectors.base import Category, Detection

NAME = "ner_spacy"
CONFIDENCE = 0.7
_LABELS = frozenset({"PERSON", "PER"})


class SpacyPersonDetector:
    name = NAME

    def __init__(self, model: str | None = None) -> None:
        import spacy  # optional: only in the throwaway environment

        self.model = (
            model
            or os.environ.get("TOKENVEIL_EVAL_SPACY_MODEL")
            or os.environ.get("SENTINEL_EVAL_SPACY_MODEL", "en_core_web_sm")
        )
        # Only the entity recognizer is needed; the rest would only add latency.
        self._nlp: Any = spacy.load(self.model, exclude=["parser", "lemmatizer", "textcat"])

    def detect(self, text: str) -> list[Detection]:
        return [
            Detection(Category.PII, "PERSON", ent.start_char, ent.end_char, CONFIDENCE, NAME)
            for ent in self._nlp(text).ents
            if ent.label_ in _LABELS
        ]
