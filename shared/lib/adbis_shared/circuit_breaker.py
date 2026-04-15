from __future__ import annotations

import asyncio
import time


class CircuitBreakerOpen(Exception):
    pass


class CircuitBreaker:
    def __init__(self, threshold: int = 3, reset_after_seconds: int = 30):
        self.threshold = threshold
        self.reset_after_seconds = reset_after_seconds
        self.failures = 0
        self.open_until = 0.0
        self._lock = asyncio.Lock()

    async def run(self, func, *args, **kwargs):
        async with self._lock:
            now = time.time()
            if now < self.open_until:
                raise CircuitBreakerOpen("circuit breaker open")
        try:
            result = await func(*args, **kwargs)
        except Exception:
            async with self._lock:
                self.failures += 1
                if self.failures >= self.threshold:
                    self.open_until = time.time() + self.reset_after_seconds
            raise
        async with self._lock:
            self.failures = 0
            self.open_until = 0
        return result
