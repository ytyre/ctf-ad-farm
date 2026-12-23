"""Small async rate limiter (evenly spaced permits, no burst)."""

from __future__ import annotations

import asyncio
import time


class LeakyBucket:
    """Serialize permits at a fixed average rate.

    The first acquire returns immediately; subsequent ones are scheduled
    ``1 / rate`` seconds apart.  This keeps us under typical per-second ACS
    limits without the thundering-herd bursts of token buckets.
    """

    def __init__(self, rate_per_sec: float):
        self.rate = float(rate_per_sec)
        self.interval = 1.0 / self.rate if self.rate > 0 else 0.0
        self._next = 0.0
        self._lock: asyncio.Lock | None = None

    async def acquire(self) -> None:
        if self.interval <= 0:
            return
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            now = time.monotonic()
            granted = max(now, self._next)
            self._next = granted + self.interval
        wait = granted - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
