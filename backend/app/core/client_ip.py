"""The real client address, also behind the bundled nginx proxy."""

from __future__ import annotations

from fastapi import Request

from app.core.config import get_settings


def client_ip(request: Request | None) -> str | None:
    if request is None:
        return None
    if get_settings().trust_proxy_headers:
        # nginx appends the address it saw, so only the LAST entry can be trusted;
        # anything before it was supplied by the client.
        forwarded = request.headers.get("x-forwarded-for", "").split(",")[-1].strip()
        if forwarded:
            return forwarded[:64]
    return request.client.host if request.client else None
