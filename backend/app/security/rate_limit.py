"""Simple in-memory sliding-window rate limiter.

Good enough for a single-process MVP. With several server processes, swap the
storage for Redis so limits are shared.
"""
import threading
import time
from collections import defaultdict, deque

from ..errors import ApiError


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_seconds: int) -> None:
        """Record one attempt; raise 429 if the key is over its limit."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window_seconds:
                q.popleft()
            if len(q) >= limit:
                retry = int(window_seconds - (now - q[0])) + 1
                raise ApiError(429, "rate_limited", "Too many attempts. Please try again later.",
                               headers={"Retry-After": str(retry)})
            q.append(now)
