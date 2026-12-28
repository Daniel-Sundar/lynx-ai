"""Domain ownership knowledge: public suffixes, brand owners, trusted and shared-hosting domains.

The XGBoost model only sees the *shape* of a hostname. Shape alone cannot tell
`accounts.google.com` (Google) from `accounts-google.com` (anyone), so this module answers
"who controls this name?" using the Public Suffix List and small, reviewable data files.
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

# Brand -> registrable domains it really operates. A country variant such as `amazon.de` is
# also accepted when its whole second-level label is the brand and the suffix is not risky.
BRAND_OWNERS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "live.com", "windows.net"},
    "office365": {"office365.com", "office.com"},
    "outlook": {"outlook.com", "office.com", "live.com"},
    "apple": {"apple.com", "icloud.com", "apple.news"},
    "icloud": {"icloud.com", "icloud-content.com"},
    "amazon": {"amazon.com", "amazonaws.com", "amazon.dev", "media-amazon.com", "amazonpay.com"},
    "google": {"google.com", "googleapis.com", "googleusercontent.com", "googleblog.com", "withgoogle.com"},
    "netflix": {"netflix.com", "nflxext.com", "netflix.net"},
    "facebook": {"facebook.com", "facebook.net", "fb.com"},
    "instagram": {"instagram.com", "cdninstagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "linkedin": {"linkedin.com", "licdn.com"},
    "dropbox": {"dropbox.com", "dropboxapi.com", "dropboxusercontent.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citibank.com", "citi.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.org"},
    "metamask": {"metamask.io"},
    "steamcommunity": {"steamcommunity.com"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com", "usps.gov"},
    "paytm": {"paytm.com", "paytm.in", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "flipkart": {"flipkart.com", "flipkart.net"},
    "hdfcbank": {"hdfcbank.com", "hdfcbank.net", "hdfcbank.bank.in"},
    "icicibank": {"icicibank.com", "icicibank.bank.in"},
    "onlinesbi": {"onlinesbi.sbi", "onlinesbi.com"},
    "irctc": {"irctc.co.in", "irctc.com"},
}

RISKY_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work", "support",
    "rest", "cyou", "cfd", "sbs", "buzz", "fit", "loan", "vip", "win", "bid", "stream", "download",
    "review", "date", "party", "racing", "accountant", "faith", "science", "quest", "shop", "cam",
    "icu", "live", "monster", "pw", "su",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "shorturl.at",
    "cutt.ly", "tiny.cc", "rebrand.ly", "s.id", "t.ly", "qrco.de", "linktr.ee", "v.gd",
}

# Hosts where the public can publish pages: the domain owner's reputation says nothing about the page.
SHARED_HOSTS = {
    "sites.google.com", "docs.google.com", "forms.gle", "drive.google.com", "script.google.com",
    "storage.googleapis.com", "firebasestorage.googleapis.com", "translate.goog", "forms.office.com",
    "sharepoint.com", "onedrive.live.com", "1drv.ms", "github.io", "githubusercontent.com",
    "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com", "appspot.com",
    "run.app", "vercel.app", "netlify.app", "herokuapp.com", "onrender.com", "glitch.me", "repl.co",
    "replit.app", "surge.sh", "weebly.com", "weeblysite.com", "wixsite.com", "wixstudio.com",
    "wordpress.com", "blogspot.com", "webflow.io", "square.site", "godaddysites.com", "myshopify.com",
    "notion.site", "canva.site", "framer.app", "framer.website", "typeform.com", "jotform.com",
    "amazonaws.com", "azurewebsites.net", "windows.net", "azurefd.net", "cloudfront.net",
    "trycloudflare.com", "ngrok.io", "ngrok-free.app", "ipfs.io", "dweb.link", "000webhostapp.com",
    "dropbox.com", "mystrikingly.com", "yolasite.com", "webador.com", "bubbleapps.io", "duckdns.org",
    "medium.com", "telegra.ph", "t.me", "discord.gg", "codesandbox.io",
}

LURE_WORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification", "account", "update", "secure",
    "security", "password", "passwd", "reset", "confirm", "suspend", "wallet", "billing", "payment",
    "credential", "webscr", "unlock", "recover", "authenticate", "validate", "refund", "kyc", "invoice",
    "restore", "webmail", "airdrop", "claim",
)

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s"})


def _read_list(name: str) -> frozenset[str]:
    path = DATA_DIR / name
    if not path.exists():
        return frozenset()
    lines = path.read_text(encoding="utf-8").splitlines()
    return frozenset(s for line in lines if (s := line.strip().lower()) and not s.startswith("#"))


@lru_cache(maxsize=1)
def _suffix_rules() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    exact, wild, exceptions = set(), set(), set()
    for rule in _read_list("public_suffixes.txt"):
        if rule.startswith("!"):
            exceptions.add(rule[1:])
        elif rule.startswith("*."):
            wild.add(rule[2:])
        else:
            exact.add(rule)
    return frozenset(exact), frozenset(wild), frozenset(exceptions)


@lru_cache(maxsize=1)
def trusted_domains() -> frozenset[str]:
    owners = {d for doms in BRAND_OWNERS.values() for d in doms}
    return (_read_list("trusted_domains.txt") | owners) - SHARED_HOSTS - SHORTENERS


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@lru_cache(maxsize=4096)
def split_host(host: str) -> tuple[str, str, str]:
    """Return (subdomain, second-level label, public suffix), e.g. ('en', 'wikipedia', 'org')."""
    host = host.lower().strip(".")
    if not host or is_ip(host):
        return "", host, ""
    labels = host.split(".")
    exact, wild, exceptions = _suffix_rules()
    cut = len(labels) - 1
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if cand in exceptions:
            cut = i + 1
            break
        if cand in exact or ".".join(labels[i + 1:]) in wild:
            cut = i
            break
    if cut <= 0:
        return "", host, ""
    return ".".join(labels[: cut - 1]), labels[cut - 1], ".".join(labels[cut:])


def registrable_domain(host: str) -> str:
    _, sld, suffix = split_host(host)
    return f"{sld}.{suffix}" if suffix else sld


def _matches(host: str, domains: set[str] | frozenset[str]) -> bool:
    labels = host.lower().strip(".").split(".")
    return any(".".join(labels[i:]) in domains for i in range(len(labels)))


def is_shared_host(host: str) -> bool:
    return _matches(host, SHARED_HOSTS)


def is_shortener(host: str) -> bool:
    return registrable_domain(host) in SHORTENERS


def is_trusted_host(host: str) -> bool:
    """True when a well-known organisation controls the host and the public cannot publish on it."""
    if is_ip(host) or is_shared_host(host) or is_shortener(host):
        return False
    return registrable_domain(host) in trusted_domains()


def _owned_by_brand(brand: str, host: str) -> bool:
    if registrable_domain(host) in BRAND_OWNERS[brand] or _matches(host, BRAND_OWNERS[brand]):
        return True
    _, sld, suffix = split_host(host)
    return sld == brand and suffix.split(".")[-1] not in RISKY_TLDS


def _within_one_edit(a: str, b: str) -> bool:
    """True if a and b differ by exactly one insert, delete, substitution or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])
    return a[i + 1:] == b[i:] if len(a) > len(b) else a[i:] == b[i + 1:]


def brand_abuse(host: str) -> tuple[str, str] | None:
    """Return (brand, kind) if the host uses a brand it does not own; kind is 'lookalike' or 'embedded'."""
    host = host.lower().strip(".")
    if not host or is_ip(host) or is_trusted_host(host):
        return None
    tokens = [t for t in re.split(r"[.\-_]", host) if t]
    embedded = None
    for token in tokens:
        plain = token.translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
        for brand in BRAND_OWNERS:
            # Letter-for-digit swaps (paypa1, amaz0n), or one typo in a long enough name (paypall).
            lookalike = token != brand and (
                plain == brand or (len(brand) >= 6 and _within_one_edit(token, brand))
            )
            contains = token == brand or (len(brand) >= 6 and brand in token)
            if not (lookalike or contains) or _owned_by_brand(brand, host):
                continue
            if lookalike:
                return brand, "lookalike"
            embedded = (brand, "embedded")
    return embedded


def lure_words_in(text: str) -> list[str]:
    low = text.lower()
    return [w for w in LURE_WORDS if w in low]
