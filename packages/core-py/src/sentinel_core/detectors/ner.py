"""Placeholder for the optional NER layer (spaCy/Presidio), not implemented yet.

It exists so the interface is fixed: when built, it returns PERSON/LOCATION/ORG
Detections like any other detector. It is off by default (SENTINEL_ENABLE_NER=false)
and will be benchmarked separately because it adds model size and latency.

Until then it refuses to run rather than returning nothing: an "enabled" detector
that silently finds nothing would give a false sense of coverage.
"""

from sentinel_core.detectors.base import Detection


class NerDetector:
    name = "ner"

    def detect(self, text: str) -> list[Detection]:
        raise NotImplementedError("NER detector is not implemented yet")
