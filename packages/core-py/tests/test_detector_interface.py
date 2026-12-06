"""The detector contract only. Real detectors arrive in Phase B."""

import pytest

from sentinel_core.detectors.base import Category, Detection, Detector


class _FakeDetector:
    name = "fake"

    def detect(self, text: str) -> list[Detection]:
        idx = text.find("secret")
        if idx < 0:
            return []
        return [
            Detection(
                category=Category.SECRET,
                entity_type="FAKE",
                start=idx,
                end=idx + len("secret"),
                confidence=1.0,
                detector=self.name,
            )
        ]


def test_any_object_with_name_and_detect_satisfies_protocol() -> None:
    assert isinstance(_FakeDetector(), Detector)


def test_detection_carries_span_confidence_and_source() -> None:
    (hit,) = _FakeDetector().detect("my secret value")

    assert (hit.start, hit.end) == (3, 9)
    assert hit.category is Category.SECRET
    assert hit.detector == "fake"


@pytest.mark.parametrize(
    ("start", "end", "confidence"),
    [(-1, 3, 0.5), (5, 5, 0.5), (6, 2, 0.5), (0, 3, 1.5), (0, 3, -0.1)],
)
def test_detection_rejects_invalid_values(start: int, end: int, confidence: float) -> None:
    with pytest.raises(ValueError):
        Detection(
            category=Category.PII,
            entity_type="X",
            start=start,
            end=end,
            confidence=confidence,
            detector="t",
        )
