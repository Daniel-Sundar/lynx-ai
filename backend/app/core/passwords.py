"""Password rules for new accounts: length first, then block the guessable ones."""

from __future__ import annotations

import re

_COMMON = (
    "password", "passw0rd", "qwerty", "letmein", "welcome", "admin", "iloveyou", "abc123", "123456", "monkey",
    "dragon", "football", "changeme", "lynx",
)


def check_password_strength(password: str, email: str = "", name: str = "") -> None:
    """Raise ValueError with advice the person can act on."""
    if len(password) < 10:
        raise ValueError("Password must have at least 10 characters.")
    low = password.lower()
    if len(set(low)) < 5:
        raise ValueError("Password repeats the same few characters. Use a more varied one.")
    personal = [p for p in re.split(r"[^a-z0-9]+", f"{email.split('@')[0]} {name}".lower()) if len(p) >= 4]
    remainder = low
    for word in (*_COMMON, *personal):
        remainder = remainder.replace(word, "")
    if len(remainder) < 6:
        raise ValueError("Password is too easy to guess. Avoid common words and your own name; try three random words.")
