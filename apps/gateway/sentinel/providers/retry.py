"""Timeouts and retries shared by the real providers."""

import asyncio
import random
from collections.abc import Awaitable, Callable

from sentinel.providers.base import ProviderError

Sleep = Callable[[float], Awaitable[None]]


async def call_with_retries[T](
    provider: str,
    attempt: Callable[[], Awaitable[T]],
    *,
    timeout_s: float,
    max_retries: int,
    base_delay_s: float = 0.5,
    sleep: Sleep = asyncio.sleep,
) -> T:
    """Run `attempt` with a per-attempt timeout; retry retryable ProviderErrors.

    Backoff is exponential with jitter. The last error is re-raised, so a caller
    always gets a ProviderError, never an unscanned or partial result.
    """
    for n in range(max_retries + 1):
        try:
            return await asyncio.wait_for(attempt(), timeout=timeout_s)
        except TimeoutError:
            error = ProviderError(provider, "timeout", retryable=True)
        except ProviderError as exc:
            error = exc
        if not error.retryable or n == max_retries:
            raise error
        # Jitter only spreads retries out; it is not security-sensitive.
        await sleep(base_delay_s * 2**n * (1 + random.random()))  # noqa: S311
    raise AssertionError("unreachable")  # pragma: no cover
