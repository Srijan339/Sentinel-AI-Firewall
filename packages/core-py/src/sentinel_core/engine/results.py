"""Result types shared by the pipeline and the policy engine."""

from dataclasses import dataclass

from sentinel_core.detectors.base import Detection


@dataclass(frozen=True, slots=True)
class StageTiming:
    stage: str  # "normalize" or a detector name
    ms: float


@dataclass(frozen=True, slots=True)
class DetectorError:
    detector: str
    # Exception type only. Messages can echo the scanned text, so they are never kept.
    error: str


@dataclass(frozen=True, slots=True)
class ScanResult:
    text: str  # the original input
    normalized: str
    # Spans index into `text` (the original), not `normalized`.
    detections: tuple[Detection, ...]
    timings: tuple[StageTiming, ...]
    errors: tuple[DetectorError, ...]

    @property
    def total_ms(self) -> float:
        return sum(t.ms for t in self.timings)
