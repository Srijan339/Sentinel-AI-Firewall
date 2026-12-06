"""Per-key token bucket, in process memory.

Limitation: with several worker processes or replicas each keeps its own buckets,
so the effective limit multiplies. A shared store (e.g. Redis) is the fix if needed.
"""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RateDecision:
    allowed: bool
    retry_after_s: float = 0.0


class RateLimiter:
    def __init__(
        self, *, per_minute: int, burst: int, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._rate = per_minute / 60.0  # tokens per second
        self._burst = float(burst)
        self._clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (tokens, updated_at)
        self._lock = threading.Lock()

    def check(self, key: str) -> RateDecision:
        with self._lock:
            now = self._clock()
            tokens, updated = self._buckets.get(key, (self._burst, now))
            tokens = min(self._burst, tokens + (now - updated) * self._rate)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return RateDecision(True)
            self._buckets[key] = (tokens, now)
            return RateDecision(False, retry_after_s=(1.0 - tokens) / self._rate)
