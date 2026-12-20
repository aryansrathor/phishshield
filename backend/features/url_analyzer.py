import ipaddress
import math
import re
from urllib.parse import urlparse
import tldextract

# suffix_list_urls=() keeps tldextract offline and fast (uses its built-in domain list)
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

# Map of brand keyword -> official legitimate domains for that brand.
# Feel free to add more brands you want to protect (e.g., banks, college portals)!
PROTECTED_BRANDS: dict[str, set[str]] = {
    "google": {"google.com", "youtube.com", "gmail.com"},
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "github": {"github.com"},
    "instagram": {"instagram.com"},
    "hdfcbank": {"hdfcbank.com"},
    "onlinesbi": {"onlinesbi.sbi", "sbi.co.in"},
}

# Flattened set of all official domains so we don't flag real sites
OFFICIAL_DOMAINS: set[str] = {
    domain for domains in PROTECTED_BRANDS.values() for domain in domains
}

# Cheap TLDs frequently abused in disposable phishing campaigns (mild signal only)
SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "work"}

# Affixes commonly glued onto brand names in phishing domains (e.g. paypallogin.xyz)
_PHISH_AFFIXES = {
    "login",
    "signin",
    "verify",
    "secure",
    "security",
    "account",
    "update",
    "support",
    "auth",
    "service",
    "confirm",
    "bank",
    "pay",
    "portal",
    "help",
}

# Credential-related words used when checking page_title brand impersonation
_TITLE_CREDENTIAL_WORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "password",
    "security",
    "netbanking",
    "unlock",
    "suspended",
    "confirm",
}


def normalize_lookalikes(text: str) -> str:
    """Convert common visual lookalike characters back to standard letters."""
    text = text.lower()
    replacements = {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "@": "a",
        "$": "s",
        "rn": "m",
        "vv": "w",
    }
    for fake, real in replacements.items():
        text = text.replace(fake, real)
    return text


def levenshtein_distance(a: str, b: str) -> int:
    """Compute minimum single-character edits (insert/delete/replace) between a and b."""
    if len(a) < len(b):
        return levenshtein_distance(b, a)
    if not b:
        return len(a)

    previous_row = list(range(len(b) + 1))
    for i, char_a in enumerate(a):
        current_row = [i + 1]
        for j, char_b in enumerate(b):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (char_a != char_b)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def shannon_entropy(text: str) -> float:
    """Measure randomness in a string (random-looking domains have higher entropy)."""
    if not text:
        return 0.0
    freq = {ch: text.count(ch) / len(text) for ch in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


def is_ip_address(host: str) -> bool:
    """Check if the hostname is a raw IPv4/IPv6 address instead of a domain name."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def is_local_host(host: str) -> bool:
    """Return True for localhost / loopback addresses used in local development."""
    host = host.lower()
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def extract_registered_domain(host: str) -> str:
    """Extract the true registrable domain (eTLD+1), e.g., accounts.google.com -> google.com."""
    ext = _EXTRACTOR(host.strip().lower())
    return f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain.lower()


def is_official_domain(url: str) -> bool:
    """Return True if the URL's true registrable domain is in OFFICIAL_DOMAINS."""
    normalized = url if "://" in url else f"http://{url}"
    host = (urlparse(normalized).hostname or "").lower()
    if not host:
        return False
    return extract_registered_domain(host) in OFFICIAL_DOMAINS


def _matches_brand_token(tokens: list[str], brand: str) -> bool:
    """Match whole brand tokens or brand + phishing affix without catching words like 'snapple'."""
    for token in tokens:
        if token == brand:
            return True
        if token.startswith(brand) and token[len(brand) :] in _PHISH_AFFIXES:
            return True
        if token.endswith(brand) and token[: -len(brand)] in _PHISH_AFFIXES:
            return True
    return False


def analyze_page_signals(
    url: str,
    has_password_field: bool = False,
    form_action_domains: list[str] | None = None,
    page_title: str | None = None,
) -> tuple[float, str, list[str]]:
    """
    Analyze URL + basic DOM signals and return:
    (risk_score between 0.0 and 1.0, verdict, list of human-readable reasons)
    """
    form_action_domains = form_action_domains or []
    score = 0.0
    reasons: list[str] = []

    # Ensure urlparse works even if the user omitted http:// or https://
    normalized_url = url if "://" in url else f"http://{url}"
    parsed = urlparse(normalized_url)
    host = (parsed.hostname or "").lower()

    if not host:
        return 0.5, "suspicious", ["Could not parse a valid hostname from URL"]

    # Extract true domain parts: e.g. login.paypal.com -> sub='login', domain='paypal', suffix='com'
    ext = _EXTRACTOR(host)
    registered_domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
    domain_label = ext.domain.lower()
    subdomain = ext.subdomain.lower()

    # 1. Check for insecure HTTP on a login page
    if parsed.scheme == "http" and has_password_field:
        score += 0.25
        reasons.append("Password field served over unencrypted HTTP")

        # 2. Check for public raw IP address host (skip local dev loopback/private IPs)
    if is_ip_address(host) and not is_local_host(host):
        score += 0.45
        reasons.append(f"URL uses a raw IP address ({host}) instead of a domain")

    # 3. Check for '@' trick (e.g., https://google.com@evil.com actually visits evil.com)
    if "@" in parsed.netloc:
        score += 0.45
        reasons.append("URL contains '@' symbol in host section (classic redirect trick)")

    # 4. Check for Punycode / IDN homograph attack
    if "xn--" in host:
        score += 0.45
        reasons.append("Domain uses Punycode (xn--), possible Unicode homograph attack")

    # 5. Suspicious TLD check
    if ext.suffix.lower() in SUSPICIOUS_TLDS:
        score += 0.20
        reasons.append(f"Uses high-abuse TLD '.{ext.suffix}'")

    # 6. Excessive hyphens or subdomains
    if domain_label.count("-") >= 2:
        score += 0.15
        reasons.append("Domain contains multiple hyphens")
    if subdomain.count(".") >= 2:
        score += 0.15
        reasons.append("Excessive subdomain depth")

    # 7. High entropy (random-generated domain like xk9q2m8z.com)
    if len(domain_label) >= 10 and shannon_entropy(domain_label) > 3.6:
        score += 0.15
        reasons.append("Domain name has unusually high randomness (entropy)")

    # 8. Brand impersonation / typosquatting check (skip if it's an official domain!)
    if registered_domain not in OFFICIAL_DOMAINS:
        clean_domain = normalize_lookalikes(domain_label)
        clean_subdomain = normalize_lookalikes(subdomain)
        domain_tokens = [t for t in re.split(r"[-._]+", clean_domain) if t]
        subdomain_tokens = [t for t in re.split(r"[-._]+", clean_subdomain) if t]
        url_brand_flagged = False

        for brand, official_set in PROTECTED_BRANDS.items():
            # Case A: Whole brand token (or brand + phishing affix) in fake domain/subdomain
            if _matches_brand_token(domain_tokens, brand) or _matches_brand_token(
                subdomain_tokens, brand
            ):
                score += 0.45
                reasons.append(
                    f"Impersonates '{brand}' outside its official domains ({', '.join(sorted(official_set))})"
                )
                url_brand_flagged = True
                break

            # Case B: Close typo / lookalike to a brand (edit distance <= 1 for short, <= 2 for longer names)
            max_edits = 1 if len(brand) <= 6 else 2
            dist = levenshtein_distance(clean_domain, brand)
            if 0 < dist <= max_edits:
                score += 0.50
                reasons.append(
                    f"Domain '{domain_label}' is a close lookalike/typo of '{brand}'"
                )
                url_brand_flagged = True
                break

        # 8b. Page-title brand impersonation check (catches cloned login pages on random domains)
        if page_title and not url_brand_flagged:
            raw_title_tokens = re.findall(r"[a-z0-9]+", page_title.lower())
            title_tokens = [normalize_lookalikes(t) for t in raw_title_tokens]
            title_lower = page_title.lower()
            has_cred_intent = (
                has_password_field
                or any(t in _TITLE_CREDENTIAL_WORDS for t in raw_title_tokens)
                or "log in" in title_lower
                or "sign in" in title_lower
            )
            if has_cred_intent:
                for brand, official_set in PROTECTED_BRANDS.items():
                    if brand in title_tokens:
                        score += 0.55 if has_password_field else 0.40
                        reasons.append(
                            f"Page title references '{brand}' with login/credential intent outside its official domains ({', '.join(sorted(official_set))})"
                        )
                        break

    # 9. Cross-origin password form submission check (compare registrable domains, not raw subdomains)
    external_actions: list[str] = []
    for d in form_action_domains:
        if not d:
            continue
        action_reg_domain = extract_registered_domain(d)
        if action_reg_domain and action_reg_domain != registered_domain:
            external_actions.append(d.lower())

    if has_password_field and external_actions:
        score += 0.40
        reasons.append(
            f"Password form submits credentials to external domain(s): {', '.join(external_actions)}"
        )
    elif has_password_field and score >= 0.25:
        score += 0.15
        reasons.append("Page requests a password on a suspicious URL")

    # Clamp score to [0.0, 1.0]
    final_score = round(min(score, 1.0), 2)

    if final_score >= 0.70:
        verdict = "phishing"
    elif final_score >= 0.35:
        verdict = "suspicious"
    else:
        verdict = "safe"

    if not reasons:
        reasons.append("No suspicious URL or form patterns detected")

    return final_score, verdict, reasons
