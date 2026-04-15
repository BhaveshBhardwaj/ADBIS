from __future__ import annotations

from collections import defaultdict, deque
from time import time

from fastapi import HTTPException, Request


class InMemoryRateLimiter:
    def __init__(self, limit_per_minute: int):
        self.limit = limit_per_minute
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def enforce(self, key: str) -> None:
        now = time()
        bucket = self._buckets[key]
        while bucket and now - bucket[0] > 60:
            bucket.popleft()
        if len(bucket) >= self.limit:
            raise HTTPException(status_code=429, detail="rate limit exceeded")
        bucket.append(now)


def rate_limit_dependency(limiter: InMemoryRateLimiter):
    def _check(request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        limiter.enforce(client_ip)

    return _check
