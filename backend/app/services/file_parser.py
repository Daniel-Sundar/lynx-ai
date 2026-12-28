"""Safe uploaded file validation and text/indicator extraction.

Uploaded files are NEVER executed. Strict extension allowlist, size limit,
and binary-header checks protect the backend.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from app.core.config import get_settings

ALLOWED_EXTENSIONS = {".txt", ".eml", ".csv", ".json", ".log", ".md"}
_URL_RE = re.compile(r"https?://[^\s<>'\"()\],;]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Disallow PE/ELF/Mach-O/ZIP/PDF executable magic prefixes
_BLOCKED_MAGIC = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"PK\x03\x04", b"\x1f\x8b")


def read_safe_text(filename: str, content: bytes, limit_mb: int) -> tuple[str, str, str]:
    """(file name, extension, text). Raises ValueError for anything that is not a small plain-text file."""
    if len(content) == 0:
        raise ValueError("Uploaded file is empty.")
    if len(content) > limit_mb * 1024 * 1024:
        raise ValueError(f"File exceeds maximum allowed size of {limit_mb} MB.")

    safe_name = Path(filename or "upload.txt").name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(
            f"Unsupported file type '{ext}'. Allowed types: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        )

    for magic in _BLOCKED_MAGIC:
        if content.startswith(magic):
            raise ValueError("File appears to be a binary or archive rather than plain text.")

    # Reject files with lots of null bytes (likely binary)
    if content[:4096].count(b"\x00") > 2:
        raise ValueError("File contains binary null bytes and cannot be processed safely as text.")

    text = content.decode("utf-8", errors="replace").strip()
    if not text:
        raise ValueError("No readable text content found in uploaded file.")
    return safe_name, ext, text


def extract_safe_text_and_indicators(filename: str, content: bytes) -> dict:
    safe_name, ext, text = read_safe_text(filename, content, get_settings().max_upload_size_mb)

    urls = list(dict.fromkeys(u.rstrip(".,;:!?\"')") for u in _URL_RE.findall(text)))[:25]
    emails = list(dict.fromkeys(_EMAIL_RE.findall(text)))[:25]
    ips = []
    for candidate in dict.fromkeys(_IP_RE.findall(text)):
        try:
            ipaddress.ip_address(candidate)
            ips.append(candidate)
        except ValueError:
            continue
        if len(ips) >= 25:
            break

    return {
        "filename": safe_name,
        "extension": ext,
        "size_bytes": len(content),
        "text_preview": text[:1500],
        "full_text": text[:25000],
        "extracted_urls": urls,
        "extracted_emails": emails,
        "extracted_ips": ips,
    }
