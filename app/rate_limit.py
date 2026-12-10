"""Thread-safe per-tenant sliding-window HTTP rate limiter."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from typing import Callable


class SlidingWindowRateLimiter:
    """In-memory per-bucket sliding-window rate limiter returning Retry-After seconds."""

    def __init__(
        self,
        max_requests: int,
        *,
        window_seconds: float = 60.0,
        clock: Callable[[], float] | None = None,
    ):
        if max_requests <= 0:
            raise ValueError("max_requests must be > 0")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._ops = 0

    def allow(self, bucket_key: str) -> tuple[bool, int]:
        """Check and record one request for ``bucket_key``.

        Returns ``(allowed, retry_after_seconds)``.
        """
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            self._ops += 1
            if self._ops % 512 == 0:
                self._sweep_idle(cutoff)

            q = self._buckets.get(bucket_key)
            if q is None:
                q = deque()
                self._buckets[bucket_key] = q

            while q and q[0] <= cutoff:
                q.popleft()

            if len(q) >= self.max_requests:
                wait = max(1, math.ceil(self.window_seconds - (now - q[0])))
                return False, wait

            q.append(now)
            return True, 0

    def _sweep_idle(self, cutoff: float) -> None:
        empty_keys = []
        for key, q in self._buckets.items():
            while q and q[0] <= cutoff:
                q.popleft()
            if not q:
                empty_keys.append(key)
        for key in empty_keys:
            del self._buckets[key]
