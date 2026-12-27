"""SSRF protection and safe URL normalization utilities.

LYNX AI never automatically visits user-submitted suspicious URLs.
These checks guard any optional server-side enrichment request to approved threat-intel APIs
and validate user-provided URLs safely.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse, urlunparse

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}

ALLOWED_SCHEMES = {"http", "https"}

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def normalize_url(raw_url: str) -> str:
    """Validate and normalize a URL string without performing any network request."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("URL contains invalid control characters.")
    if len(cleaned) > 2048:
        raise ValueError("URL exceeds maximum allowed length of 2048 characters.")

    # Add http:// only if no scheme is present at all (avoid mangling javascript:, file:, data:)
    if "://" not in cleaned:
        lower = cleaned.lower()
        for dangerous in ("javascript:", "data:", "vbscript:", "file:", "ftp:", "gopher:", "dict:"):
            if lower.startswith(dangerous):
                raise ValueError(f"Unsupported or unsafe URL scheme: {dangerous}")
        cleaned = f"http://{cleaned}"

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"Only http and https URLs are supported (got '{scheme}').")

    if not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must include a valid host or domain.")

    hostname = parsed.hostname.lower().strip(".")
    if not hostname:
        raise ValueError("URL hostname cannot be empty.")

    # Rebuild normalized URL (strip fragment to reduce noise while keeping path/query)
    port_part = f":{parsed.port}" if parsed.port else ""
    userinfo_part = ""
    if parsed.username:
        userinfo_part = parsed.username
        if parsed.password:
            userinfo_part += f":{parsed.password}"
        userinfo_part += "@"

    display_host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{userinfo_part}{display_host}{port_part}"
    path = parsed.path or ""
    normalized = urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))
    return normalized


def is_ip_restricted(ip_str: str) -> bool:
    """Return True if an IP address is private, loopback, link-local, multicast, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_safe_external_url(url: str, resolve_dns: bool = False) -> str:
    """Ensure a URL target is safe against SSRF before any server-side HTTP request."""
    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower().strip(".")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise ValueError(f"Blocked internal/reserved hostname: {hostname}")

    # Direct IP literal check
    try:
        ip = ipaddress.ip_address(hostname)
        if is_ip_restricted(str(ip)):
            raise ValueError(f"Blocked private or reserved IP address: {hostname}")
    except ValueError as exc:
        if "Blocked private" in str(exc):
            raise
        # Not an IP literal; optionally check DNS resolution
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
            except socket.gaierror as dns_exc:
                raise ValueError(f"Could not safely resolve hostname: {hostname}") from dns_exc
            for info in infos:
                addr = info[4][0]
                if is_ip_restricted(addr):
                    raise ValueError(
                        f"Hostname '{hostname}' resolves to a restricted IP address and was blocked."
                    )

    return normalized


def is_valid_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def defang_url(url: str) -> str:
    """Return a safely defanged representation for display in reports/logs."""
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
