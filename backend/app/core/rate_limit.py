"""In-memory sliding-window rate limiter middleware (no Redis required)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.client_ip import client_ip
from app.core.config import get_settings
from app.core.security import decode_token


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            # Periodic cleanup to prevent unbounded growth
            if len(self._buckets) > 4096:
                stale = [k for k, v in self._buckets.items() if not v or v[-1] <= cutoff]
                for k in stale[:1024]:
                    self._buckets.pop(k, None)
            return True, 0


limiter = SlidingWindowLimiter()


def _caller(request: Request) -> str:
    """Signed-in people get their own allowance, so a school or office behind one address does not share one."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "bearer" and token:
        try:
            return f"user:{decode_token(token)['sub']}"
        except ValueError:
            pass  # a bad token counts against the address, so made-up tokens gain nothing
    return client_ip(request) or "unknown"


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        if path in ("/health", "/api/v1/health", "/docs", "/redoc", "/openapi.json"):
            return await call_next(request)

        settings = get_settings()
        is_auth = path.startswith("/api/v1/auth/login") or path.startswith("/api/v1/auth/register")
        limit = settings.auth_rate_limit_per_minute if is_auth else settings.rate_limit_per_minute
        bucket_key = f"{client_ip(request) or 'unknown'}:auth" if is_auth else f"{_caller(request)}:api"

        allowed, retry_after = limiter.allow(bucket_key, limit=limit, window_seconds=60.0)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Too many requests in a short time. Please wait a minute and try again.",
                    "error_code": "RATE_LIMITED",
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("X-XSS-Protection", "1; mode=block")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
