"""URL feature extraction + human-readable reasons.

Everything here is static, lexical analysis of the URL string.
The URL is never opened or fetched, so scanning a malicious link is safe.
"""
import math
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account", "banking",
    "confirm", "password", "wallet", "invoice", "suspend", "unlock", "billing",
    "free", "bonus", "gift", "recover",
]
BRANDS = [
    "paypal", "google", "facebook", "microsoft", "apple", "amazon", "netflix",
    "instagram", "whatsapp", "sbi", "hdfc", "icici", "paytm", "linkedin",
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy"}
RISKY_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "work", "support", "country", "icu"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}
IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length",
    "num_dots", "num_hyphens", "num_digits", "digit_ratio", "num_special",
    "num_subdomains", "path_depth", "host_entropy",
    "has_at", "has_ip", "has_port", "has_https", "has_punycode",
    "is_shortener", "risky_tld", "keyword_count", "brand_mismatch",
    "double_slash_in_path", "hyphen_in_domain",
]


def normalise(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {c: text.count(c) for c in set(text)}
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def split_host(host: str):
    """Return (subdomain, registered_domain, tld) without extra dependencies."""
    if IP_RE.match(host):
        return "", host, ""
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[:-3]), ".".join(labels[-3:]), labels[-1]
    return ".".join(labels[:-2]), ".".join(labels[-2:]), labels[-1]


def _parse(url: str):
    parsed = urlparse(normalise(url))
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    return parsed, host, port


def extract_dict(url: str) -> dict:
    parsed, host, port = _parse(url)
    full = normalise(url)
    sub, domain, tld = split_host(host)
    domain_name = domain.split(".")[0] if domain else ""
    lowered = full.lower()

    digits = sum(c.isdigit() for c in full)
    return {
        "url_length": len(full),
        "host_length": len(host),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "num_dots": full.count("."),
        "num_hyphens": full.count("-"),
        "num_digits": digits,
        "digit_ratio": digits / max(len(full), 1),
        "num_special": sum(full.count(c) for c in "@?&=_%~#"),
        "num_subdomains": len([s for s in sub.split(".") if s]),
        "path_depth": len([p for p in parsed.path.split("/") if p]),
        "host_entropy": _entropy(host),
        "has_at": int("@" in parsed.netloc),
        "has_ip": int(bool(IP_RE.match(host))),
        "has_port": int(port not in (None, 80, 443)),
        "has_https": int(parsed.scheme == "https"),
        "has_punycode": int("xn--" in host),
        "is_shortener": int(domain in SHORTENERS),
        "risky_tld": int(tld in RISKY_TLDS),
        "keyword_count": sum(w in lowered for w in SUSPICIOUS_WORDS),
        "brand_mismatch": int(any(b in host and b != domain_name for b in BRANDS)),
        "double_slash_in_path": int("//" in parsed.path),
        "hyphen_in_domain": int("-" in domain_name),
    }


def extract(url: str) -> list:
    d = extract_dict(url)
    return [d[name] for name in FEATURE_NAMES]


def explain(url: str) -> list:
    """Plain-language reasons, each tagged 'risk' or 'ok'."""
    f = extract_dict(url)
    _, host, _ = _parse(url)
    out = []

    def add(kind, text):
        out.append({"kind": kind, "text": text})

    if f["has_ip"]:
        add("risk", "The address is a raw IP number instead of a domain name.")
    if f["has_at"]:
        add("risk", "The URL contains '@', which can hide the real destination.")
    if f["brand_mismatch"]:
        add("risk", "A well-known brand name appears in the address, but the site is not that brand's own domain.")
    if f["is_shortener"]:
        add("risk", "This is a shortened link, so the final destination is hidden.")
    if f["risky_tld"]:
        add("risk", "The domain ends in an extension that is often used for throwaway sites.")
    if f["has_punycode"]:
        add("risk", "The domain uses punycode (xn--), which can imitate look-alike characters.")
    if f["keyword_count"] >= 2:
        add("risk", f"The URL contains {f['keyword_count']} pressure words such as 'login', 'verify' or 'secure'.")
    if f["num_subdomains"] >= 3:
        add("risk", f"There are {f['num_subdomains']} subdomain levels, which is unusually many.")
    if f["hyphen_in_domain"] and f["num_hyphens"] >= 3:
        add("risk", "The domain name is stuffed with hyphens.")
    if f["has_port"]:
        add("risk", "The URL uses a non-standard port.")
    if f["url_length"] > 90:
        add("risk", f"The URL is very long ({f['url_length']} characters).")
    if f["double_slash_in_path"]:
        add("risk", "The path contains '//', a common redirect trick.")
    if f["has_https"]:
        add("ok", "Uses HTTPS. Note that many phishing sites use HTTPS too, so this alone proves nothing.")
    else:
        add("risk", "Does not use HTTPS.")
    if not any(r["kind"] == "risk" for r in out):
        add("ok", "No common phishing patterns found in the URL text.")
    return out
