"""Pure lexical & structural URL feature extractor shared by training and live inference.

IMPORTANT: LYNX AI never fetches webpage HTML when analyzing suspicious URLs.
Therefore, ALL features in this module are computed strictly from the raw URL string,
guaranteeing 100% feature parity between training (UCI PhiUSIIL raw URLs) and inference.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

from app.core.ssrf import normalize_url

SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click",
    "link", "work", "support", "rest", "cyou", "cfd", "sbs", "buzz", "fit",
    "loan", "vip", "win", "bid", "stream", "download", "review", "date",
    "party", "racing", "accountant", "faith", "science", "quest", "shop",
    "cam", "icu", "live", "monster", "pw", "ru", "cn", "su",
}

COMMON_LEGIT_TLDS = {
    "com", "org", "net", "edu", "gov", "io", "co", "uk", "de", "fr",
    "ca", "au", "jp", "in", "ai", "dev", "app", "mil", "int",
}

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "account",
    "update", "secure", "security", "banking", "bank", "paypal", "password",
    "reset", "confirm", "suspend", "suspended", "urgent", "alert", "wallet",
    "invoice", "payroll", "billing", "payment", "credential", "webscr",
    "unlock", "recover", "auth", "sso", "token", "office365", "microsoft",
    "appleid", "amazon", "google", "dropbox", "docusign", "netflix", "meta",
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "shorturl.at", "cutt.ly", "tiny.cc", "rebrand.ly",
}

FEATURE_NAMES: list[str] = [
    "domain_length",
    "has_ip_literal",
    "has_ipv6_literal",
    "has_punycode",
    "subdomain_count",
    "hyphen_count_domain",
    "digit_count_domain",
    "digit_ratio_domain",
    "domain_entropy",
    "tld_length",
    "is_suspicious_tld",
    "is_common_tld",
    "is_shortener",
    "avg_subdomain_length",
    "char_continuation_rate",
    "max_consecutive_digits",
    "max_consecutive_hyphens",
    "suspicious_keyword_count",
    "brand_keyword_in_subdomain",
    "unique_char_ratio",
    "dot_count",
    "has_digit_in_sld",
]

# Full lexical features retained for analyst-facing evidence cards & UI display
LEGACY_FULL_URL_KEYS: list[str] = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "is_https",
    "has_ip_literal",
    "has_ipv6_literal",
    "has_at_symbol",
    "has_double_slash_redirect",
    "has_punycode",
    "has_non_standard_port",
    "dot_count",
    "subdomain_count",
    "hyphen_count_domain",
    "hyphen_count_url",
    "underscore_count",
    "slash_count",
    "question_count",
    "equal_count",
    "ampersand_count",
    "percent_count",
    "digit_count_url",
    "digit_count_domain",
    "digit_ratio_url",
    "digit_ratio_domain",
    "letter_ratio_url",
    "special_char_count",
    "special_char_ratio",
    "url_entropy",
    "domain_entropy",
    "path_entropy",
    "tld_length",
    "is_suspicious_tld",
    "is_common_tld",
    "is_shortener",
    "has_www_prefix",
    "longest_token_length",
    "avg_subdomain_length",
    "max_consecutive_digits",
    "max_consecutive_hyphens",
    "char_continuation_rate",
    "suspicious_keyword_count",
    "brand_keyword_in_subdomain",
    "brand_keyword_in_path",
    "path_depth",
    "query_param_count",
    "has_executable_ext",
    "has_php_or_html_ext",
    "has_hex_encoding",
    "unique_char_ratio",
]

BRAND_KEYWORDS = (
    "paypal", "microsoft", "apple", "appleid", "amazon", "google", "netflix",
    "facebook", "instagram", "linkedin", "dropbox", "docusign", "office365",
    "chase", "wellsfargo", "citibank", "bankofamerica", "dhl", "fedex", "usps",
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _max_run(text: str, predicate) -> int:
    best = 0
    curr = 0
    for ch in text:
        if predicate(ch):
            curr += 1
            if curr > best:
                best = curr
        else:
            curr = 0
    return best


def _char_continuation_rate(text: str) -> float:
    """Measure longest contiguous alpha/digit/special transitions (PhiUSIIL-inspired, pure lexical)."""
    if not text:
        return 0.0
    total = len(text)
    alpha_run = _max_run(text, str.isalpha)
    digit_run = _max_run(text, str.isdigit)
    other_run = _max_run(text, lambda c: not c.isalnum())
    return round((alpha_run + digit_run + other_run) / total, 6)


def _is_ipv4(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.version == 4
    except ValueError:
        return False


def _is_ipv6(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.version == 6
    except ValueError:
        return False


def extract_url_features(raw_url: str, already_normalized: bool = False) -> dict[str, float]:
    """Extract deterministic lexical/structural features from a raw URL string.

    Uses fallback minimal parsing when `already_normalized` is True so batch training
    stays fast while keeping exact parity with live inference.
    """
    if already_normalized:
        url = raw_url.strip()
        if "://" not in url:
            url = f"http://{url}"
    else:
        url = normalize_url(raw_url)

    parsed = urlparse(url)
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower().strip(".")
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = url.lower()

    url_len = max(1, len(url))
    domain_len = len(host)
    path_len = len(path)
    query_len = len(query)

    is_ipv4 = 1.0 if _is_ipv4(host) else 0.0
    is_ipv6 = 1.0 if _is_ipv6(host) else 0.0
    has_ip = 1.0 if (is_ipv4 or is_ipv6) else 0.0

    # Split domain labels
    labels = [lbl for lbl in host.split(".") if lbl] if not has_ip else []
    tld = labels[-1] if labels else ""
    has_www = 1.0 if (labels and labels[0] == "www") else 0.0
    core_labels = labels[1:] if has_www else labels
    subdomain_labels = core_labels[:-2] if len(core_labels) >= 3 else []
    subdomain_count = float(len(subdomain_labels))
    subdomain_text = ".".join(subdomain_labels)
    avg_sub_len = (
        sum(len(s) for s in subdomain_labels) / len(subdomain_labels)
        if subdomain_labels
        else 0.0
    )

    # Check port
    try:
        port = parsed.port
    except ValueError:
        port = None
    non_std_port = 1.0 if (port is not None and port not in (80, 443)) else 0.0

    # Double slash redirect after scheme
    after_scheme = url.split("://", 1)[1] if "://" in url else url
    has_double_slash = 1.0 if "//" in after_scheme else 0.0

    digits_url = sum(c.isdigit() for c in url)
    digits_dom = sum(c.isdigit() for c in host)
    letters_url = sum(c.isalpha() for c in url)
    special_chars = sum(not c.isalnum() for c in url)

    tokens = [t for t in re.split(r"[^a-zA-Z0-9]+", after_scheme) if t]
    longest_tok = float(max((len(t) for t in tokens), default=0))

    path_segments = [s for s in path.split("/") if s]
    query_params = [p for p in query.split("&") if p] if query else []

    lower_path = path.lower()
    has_exec = 1.0 if re.search(r"\.(exe|zip|scr|bat|cmd|msi|apk|js|vbs|jar|ps1)(\?|$)", lower_path) else 0.0
    has_php_html = 1.0 if re.search(r"\.(php|asp|aspx|jsp|htm|html)(\?|$)", lower_path) else 0.0
    has_hex = 1.0 if re.search(r"%[0-9a-fA-F]{2}", url) else 0.0

    kw_count = float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower))
    brand_sub = 1.0 if any(b in subdomain_text for b in BRAND_KEYWORDS) else 0.0
    brand_path = 1.0 if any(b in lower_path for b in BRAND_KEYWORDS) else 0.0

    bare_domain = ".".join(core_labels[-2:]) if len(core_labels) >= 2 else host

    return {
        "url_length": float(len(url)),
        "domain_length": float(domain_len),
        "path_length": float(path_len),
        "query_length": float(query_len),
        "is_https": 1.0 if scheme == "https" else 0.0,
        "has_ip_literal": has_ip,
        "has_ipv6_literal": is_ipv6,
        "has_at_symbol": 1.0 if "@" in after_scheme else 0.0,
        "has_double_slash_redirect": has_double_slash,
        "has_punycode": 1.0 if "xn--" in host else 0.0,
        "has_non_standard_port": non_std_port,
        "dot_count": float(url.count(".")),
        "subdomain_count": subdomain_count,
        "hyphen_count_domain": float(host.count("-")),
        "hyphen_count_url": float(url.count("-")),
        "underscore_count": float(url.count("_")),
        "slash_count": float(after_scheme.count("/")),
        "question_count": float(url.count("?")),
        "equal_count": float(url.count("=")),
        "ampersand_count": float(url.count("&")),
        "percent_count": float(url.count("%")),
        "digit_count_url": float(digits_url),
        "digit_count_domain": float(digits_dom),
        "digit_ratio_url": round(digits_url / url_len, 6),
        "digit_ratio_domain": round(digits_dom / max(1, domain_len), 6),
        "letter_ratio_url": round(letters_url / url_len, 6),
        "special_char_count": float(special_chars),
        "special_char_ratio": round(special_chars / url_len, 6),
        "url_entropy": round(shannon_entropy(url_lower), 6),
        "domain_entropy": round(shannon_entropy(host), 6),
        "path_entropy": round(shannon_entropy(lower_path), 6),
        "tld_length": float(len(tld)),
        "is_suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "is_common_tld": 1.0 if tld in COMMON_LEGIT_TLDS else 0.0,
        "is_shortener": 1.0 if bare_domain in SHORTENER_DOMAINS else 0.0,
        "has_www_prefix": has_www,
        "longest_token_length": longest_tok,
        "avg_subdomain_length": round(avg_sub_len, 6),
        "max_consecutive_digits": float(_max_run(after_scheme, str.isdigit)),
        "max_consecutive_hyphens": float(_max_run(after_scheme, lambda c: c == "-")),
        "char_continuation_rate": _char_continuation_rate(host),
        "suspicious_keyword_count": kw_count,
        "brand_keyword_in_subdomain": brand_sub,
        "brand_keyword_in_path": brand_path,
        "path_depth": float(len(path_segments)),
        "query_param_count": float(len(query_params)),
        "has_executable_ext": has_exec,
        "has_php_or_html_ext": has_php_html,
        "has_hex_encoding": has_hex,
        "unique_char_ratio": round(len(set(url_lower)) / url_len, 6),
    }


def extract_canonical_host_features(raw_url: str, already_normalized: bool = False) -> dict[str, float]:
    """Extract bias-robust, www-stripped canonical host features for XGBoost training/inference.

    UCI PhiUSIIL exhibits severe collection bias: 100% of legitimate rows start with
    `https://www.` and contain zero path slashes. Stripping scheme, `www.`, and path presence
    prevents the model from memorizing dataset-collection artifacts and improves real-world
    generalization on deep legitimate URLs (e.g., docs/github/wikipedia).
    """
    if already_normalized:
        url = raw_url.strip()
        if "://" not in url:
            url = f"http://{url}"
    else:
        url = normalize_url(raw_url)

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]

    is_ipv4 = 1.0 if _is_ipv4(host) else 0.0
    is_ipv6 = 1.0 if _is_ipv6(host) else 0.0
    has_ip = 1.0 if (is_ipv4 or is_ipv6) else 0.0

    labels = [lbl for lbl in host.split(".") if lbl] if not has_ip else []
    tld = labels[-1] if labels else ""
    subs = labels[:-2] if len(labels) >= 3 else []
    sub_str = ".".join(subs)
    bare_dom = ".".join(labels[-2:]) if len(labels) >= 2 else host
    sld = labels[-2] if len(labels) >= 2 else host

    hlen = max(1, len(host))
    digits = sum(c.isdigit() for c in host)
    hyps = host.count("-")
    alpha_run = _max_run(host, str.isalpha)
    digit_run = _max_run(host, str.isdigit)

    return {
        "domain_length": float(len(host)),
        "has_ip_literal": has_ip,
        "has_ipv6_literal": is_ipv6,
        "has_punycode": 1.0 if "xn--" in host else 0.0,
        "subdomain_count": float(len(subs)),
        "hyphen_count_domain": float(hyps),
        "digit_count_domain": float(digits),
        "digit_ratio_domain": round(digits / hlen, 6),
        "domain_entropy": round(shannon_entropy(host), 6),
        "tld_length": float(len(tld)),
        "is_suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "is_common_tld": 1.0 if tld in COMMON_LEGIT_TLDS else 0.0,
        "is_shortener": 1.0 if bare_dom in SHORTENER_DOMAINS else 0.0,
        "avg_subdomain_length": round((sum(len(s) for s in subs) / len(subs)) if subs else 0.0, 6),
        "char_continuation_rate": round((alpha_run + digit_run) / hlen, 6),
        "max_consecutive_digits": float(_max_run(host, str.isdigit)),
        "max_consecutive_hyphens": float(_max_run(host, lambda c: c == "-")),
        "suspicious_keyword_count": float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in host)),
        "brand_keyword_in_subdomain": 1.0 if any(b in sub_str for b in BRAND_KEYWORDS) else 0.0,
        "unique_char_ratio": round(len(set(host)) / hlen, 6),
        "dot_count": float(host.count(".")),
        "has_digit_in_sld": 1.0 if any(c.isdigit() for c in sld) else 0.0,
    }


def features_to_vector(features: dict[str, float], schema: list[str] | None = None) -> list[float]:
    keys = schema or FEATURE_NAMES
    return [float(features.get(k, 0.0)) for k in keys]


def extract_human_evidence(features: dict[str, float], url: str) -> list[dict[str, str]]:
    """Produce interpretable lexical observations for analysts (does not claim causation)."""
    evidence: list[dict[str, str]] = []
    if features.get("is_https", 0.0) == 0.0:
        evidence.append({"feature": "is_https", "observation": "URL uses unencrypted HTTP rather than HTTPS.", "weight": "high"})
    else:
        evidence.append({"feature": "is_https", "observation": "URL uses HTTPS transport (note: phishing sites can also use HTTPS).", "weight": "low"})

    if features.get("has_ip_literal", 0.0) > 0:
        evidence.append({"feature": "has_ip_literal", "observation": "Host is a raw IP address instead of a registered domain name.", "weight": "high"})
    if features.get("has_punycode", 0.0) > 0:
        evidence.append({"feature": "has_punycode", "observation": "Contains punycode (xn--), which can be used in homograph lookalike domains.", "weight": "high"})
    if features.get("has_at_symbol", 0.0) > 0:
        evidence.append({"feature": "has_at_symbol", "observation": "Contains '@' in URL authority/path, potentially obscuring the real destination host.", "weight": "high"})
    if features.get("subdomain_count", 0.0) >= 2:
        evidence.append({"feature": "subdomain_count", "observation": f"Contains {int(features['subdomain_count'])} subdomain levels beyond the registrable domain.", "weight": "medium"})
    if features.get("is_suspicious_tld", 0.0) > 0:
        evidence.append({"feature": "is_suspicious_tld", "observation": "Uses a top-level domain frequently abused in spam/phishing campaigns.", "weight": "medium"})
    if features.get("is_shortener", 0.0) > 0:
        evidence.append({"feature": "is_shortener", "observation": "Uses a URL shortener that obscures the final destination.", "weight": "medium"})
    if features.get("suspicious_keyword_count", 0.0) >= 2:
        evidence.append({"feature": "suspicious_keyword_count", "observation": f"Contains {int(features['suspicious_keyword_count'])} security/credential-related tokens.", "weight": "medium"})
    if features.get("brand_keyword_in_subdomain", 0.0) > 0 or features.get("brand_keyword_in_path", 0.0) > 0:
        evidence.append({"feature": "brand_impersonation_pattern", "observation": "Brand keyword appears in subdomain or path rather than primary domain.", "weight": "high"})
    if features.get("url_length", 0.0) > 100:
        evidence.append({"feature": "url_length", "observation": f"Unusually long URL ({int(features['url_length'])} characters).", "weight": "medium"})
    if features.get("url_entropy", 0.0) > 4.2:
        evidence.append({"feature": "url_entropy", "observation": f"High lexical entropy ({features['url_entropy']:.2f} bits/char), suggesting obfuscated or randomized strings.", "weight": "medium"})
    if features.get("has_executable_ext", 0.0) > 0:
        evidence.append({"feature": "has_executable_ext", "observation": "Path ends with an executable or archive extension.", "weight": "high"})
    if features.get("has_double_slash_redirect", 0.0) > 0:
        evidence.append({"feature": "has_double_slash_redirect", "observation": "Contains extra '//' after the scheme, sometimes indicating open redirects.", "weight": "medium"})
    if features.get("has_non_standard_port", 0.0) > 0:
        evidence.append({"feature": "has_non_standard_port", "observation": "Specifies a non-standard port outside 80/443.", "weight": "medium"})
    if not evidence:
        evidence.append({"feature": "lexical_baseline", "observation": f"Parsed cleanly: {url[:80]}", "weight": "low"})
    return evidence
