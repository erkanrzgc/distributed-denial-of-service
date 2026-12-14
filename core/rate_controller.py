from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class RateSample:
    elapsed: float
    rate: float


class GlobalRateController:
    """A shared, monotonic request scheduler.

    Workers call :meth:`acquire`; spacing is calculated globally, so ``rate`` is
    aggregate RPS rather than per-worker RPS. The optional ramp changes aggregate
    rate monotonically from ``ramp_start`` to ``rate``.
    """

    def __init__(
        self,
        rate: float,
        *,
        ramp_start: float = 0,
        ramp_duration: float = 0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        if ramp_start < 0 or ramp_duration < 0:
            raise ValueError("ramp values cannot be negative")
        self.rate = float(rate)
        self.ramp_start = float(ramp_start or rate)
        self.ramp_duration = float(ramp_duration)
        self._clock = clock
        self._started = clock()
        self._next = self._started
        self._lock = asyncio.Lock()
        self.samples: list[RateSample] = []

    def current_rate(self, now: Optional[float] = None) -> float:
        now = self._clock() if now is None else now
        elapsed = max(0.0, now - self._started)
        if self.ramp_duration <= 0 or elapsed >= self.ramp_duration:
            return self.rate
        fraction = elapsed / self.ramp_duration
        return max(0.001, self.ramp_start + (self.rate - self.ramp_start) * fraction)

    async def acquire(self) -> None:
        async with self._lock:
            now = self._clock()
            scheduled = max(now, self._next)
            current = self.current_rate(scheduled)
            self._next = scheduled + (1.0 / current)
            self.samples.append(RateSample(max(0.0, scheduled - self._started), current))
            delay = scheduled - now
        if delay > 0:
            await asyncio.sleep(delay)
