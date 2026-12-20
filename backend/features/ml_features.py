from urllib.parse import urlparse

from backend.features.url_analyzer import (
    _EXTRACTOR,
    SUSPICIOUS_TLDS,
    is_ip_address,
    shannon_entropy,
)

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "secure",
    "account",
    "update",
    "confirm",
    "banking",
    "wallet",
    "password",
)

# Fixed order of features so training and prediction always match column-for-column
FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "digit_ratio",
    "num_subdomains",
    "has_ip",
    "has_at_symbol",
    "has_https",
    "suspicious_tld",
    "domain_entropy",
    "suspicious_keyword_count",
]


def extract_url_features(url: str) -> dict[str, float]:
    """Convert a raw URL string into a dictionary of numeric ML features."""
    normalized = url if "://" in url else f"http://{url}"
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()

    ext = _EXTRACTOR(host)
    subdomain = ext.subdomain.strip()
    domain_label = ext.domain.lower()

    num_digits = sum(ch.isdigit() for ch in host)
    keyword_hits = sum(
        1 for kw in SUSPICIOUS_KEYWORDS if kw in host or kw in path_and_query
    )

    return {
        "url_length": float(len(normalized)),
        "host_length": float(len(host)),
        "path_length": float(len(parsed.path)),
        "num_dots": float(host.count(".")),
        "num_hyphens": float(host.count("-")),
        "num_digits": float(num_digits),
        "digit_ratio": round(num_digits / max(len(host), 1), 4),
        "num_subdomains": float(0 if not subdomain else subdomain.count(".") + 1),
        "has_ip": float(is_ip_address(host)),
        "has_at_symbol": float("@" in parsed.netloc),
        "has_https": float(parsed.scheme == "https"),
        "suspicious_tld": float(ext.suffix.lower() in SUSPICIOUS_TLDS),
        "domain_entropy": round(shannon_entropy(domain_label), 4),
        "suspicious_keyword_count": float(keyword_hits),
    }


def features_to_vector(url: str) -> list[float]:
    """Return numeric features in the exact order defined by FEATURE_NAMES."""
    feats = extract_url_features(url)
    return [feats[name] for name in FEATURE_NAMES]
