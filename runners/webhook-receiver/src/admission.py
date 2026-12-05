"""Process-local ingress admission with bounded state and no waiting queue."""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable, Mapping


class Admission:
    def __init__(self, env: Mapping[str, str], clock: Callable[[], float] = time.monotonic):
        def positive(name: str, default: int) -> int:
            value = int(env.get(name, str(default)))
            if value <= 0:
                raise ValueError(f"{name} must be a positive integer")
            return value

        self.capacity = positive("WEBHOOK_MAX_INFLIGHT", 4)
        self.rate = positive("WEBHOOK_REQUESTS_PER_SECOND", 10)
        self.burst = positive("WEBHOOK_REQUEST_BURST", 20)
        self._clock = clock
        self._updated = clock()
        self._tokens = float(self.burst)
        self._active = 0
        self._lock = threading.Lock()

    def acquire(self) -> int:
        """Return zero if admitted, else a positive Retry-After in seconds."""
        with self._lock:
            now = self._clock()
            self._tokens = min(self.burst, self._tokens + max(0, now - self._updated) * self.rate)
            self._updated = now
            if self._active >= self.capacity:
                return 1
            if self._tokens < 1:
                return max(1, math.ceil((1 - self._tokens) / self.rate))
            self._tokens -= 1
            self._active += 1
            return 0

    def release(self) -> None:
        with self._lock:
            self._active -= 1
