"""Static phishing URL analyzer using Python standard library only.

Security guarantee:
- NEVER opens, fetches, resolves, pings, or follows any user-submitted URL.
- Inspects only the raw URL string using urllib.parse, ipaddress, and regex.
- Never claims that a URL is guaranteed safe.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import unquote, urlparse

MAX_URL_LENGTH = 2048

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "log-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "password",
    "passwd",
    "banking",
    "bank",
    "wallet",
    "paypal",
    "support",
    "suspend",
    "suspended",
    "locked",
    "urgent",
    "billing",
    "invoice",
    "credential",
    "otp",
    "kyc",
    "refund",
    "bonus",
    "gift",
    "free",
    "prize",
    "winner",
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "shorturl.at",
        "tiny.cc",
        "rb.gy",
        "cutt.ly",
        "rebrand.ly",
        "s.id",
        "v.gd",
    }
)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "zip",
        "mov",
        "xyz",
        "top",
        "click",
        "link",
        "gq",
        "ml",
        "cf",
        "tk",
        "ga",
        "work",
        "support",
        "review",
        "country",
        "stream",
    }
)

BRAND_IMPERSONATION_TERMS: tuple[str, ...] = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "chase",
    "hdfc",
    "sbi",
    "icici",
)

VALID_SCHEMES: frozenset[str] = frozenset({"http", "https"})


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal."""
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _add_indicator(
    indicators: list[dict[str, Any]],
    code: str,
    title: str,
    severity: str,
    points: int,
    explanation: str,
) -> None:
    indicators.append(
        {
            "code": code,
            "title": title,
            "severity": severity,
            "points": points,
            "explanation": explanation,
        }
    )


def analyze_url(raw_url: str) -> dict[str, Any]:
    """Statically analyze a URL string for phishing heuristics.

    Raises ValueError if the input is empty or not a string.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    url = raw_url.strip()
    if not url:
        raise ValueError("Please enter a URL to analyze.")

    if len(url) > MAX_URL_LENGTH:
        return {
            "valid": False,
            "risk_score": 85,
            "verdict": "POTENTIALLY PHISHING",
            "hostname": None,
            "scheme": None,
            "uses_https": False,
            "indicators": [
                {
                    "code": "EXCESSIVE_LENGTH_OVERFLOW",
                    "title": "Extremely long URL",
                    "severity": "high",
                    "points": 85,
                    "explanation": (
                        f"The URL exceeds {MAX_URL_LENGTH} characters. Attackers sometimes "
                        "use abnormally long URLs to obscure the real destination."
                    ),
                }
            ],
            "recommendation": (
                "Do not click this URL. Manually navigate to the official website by typing "
                "its known address into your browser."
            ),
            "disclaimer": (
                "Analysis is heuristic and string-based only. No external request was made "
                "to this URL, and no result guarantees complete safety."
            ),
        }

    # Check for control characters or embedded whitespace
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return {
            "valid": False,
            "risk_score": 70,
            "verdict": "POTENTIALLY PHISHING",
            "hostname": None,
            "scheme": None,
            "uses_https": False,
            "indicators": [
                {
                    "code": "CONTROL_CHARACTERS",
                    "title": "Contains hidden control characters",
                    "severity": "high",
                    "points": 70,
                    "explanation": "Control characters can be used to obfuscate URLs or spoof display text.",
                }
            ],
            "recommendation": "Avoid opening this link; verify the sender through a trusted channel.",
            "disclaimer": (
                "Analysis is heuristic and string-based only. No external request was made "
                "to this URL, and no result guarantees complete safety."
            ),
        }

    # Prepend http:// temporarily only if user omitted scheme? Better: flag missing scheme.
    has_scheme = "://" in url
    parse_target = url if has_scheme else f"http://{url}"

    try:
        parsed = urlparse(parse_target)
        # Access .port to trigger ValueError on malformed ports (e.g. :abc or :99999)
        port = parsed.port
    except ValueError:
        return {
            "valid": False,
            "risk_score": 65,
            "verdict": "SUSPICIOUS",
            "hostname": None,
            "scheme": None,
            "uses_https": False,
            "indicators": [
                {
                    "code": "MALFORMED_URL_PORT",
                    "title": "Malformed URL or invalid port",
                    "severity": "high",
                    "points": 65,
                    "explanation": (
                        "The URL contains an invalid port number or malformed authority section "
                        "that could confuse parsers or users."
                    ),
                }
            ],
            "recommendation": "Do not visit this malformed URL.",
            "disclaimer": (
                "Analysis is heuristic and string-based only. No external request was made "
                "to this URL, and no result guarantees complete safety."
            ),
        }

    hostname = (parsed.hostname or "").lower()
    scheme = parsed.scheme.lower() if has_scheme else ""

    if not hostname or (" " in url) or ("." not in hostname and not _is_ip_address(hostname)):
        return {
            "valid": False,
            "risk_score": 0,
            "verdict": "INVALID URL",
            "hostname": hostname or None,
            "scheme": scheme or None,
            "uses_https": False,
            "indicators": [
                {
                    "code": "INVALID_URL_FORMAT",
                    "title": "Invalid URL format",
                    "severity": "info",
                    "points": 0,
                    "explanation": (
                        "The input does not look like a valid web URL with a domain name "
                        "(for example, https://example.com)."
                    ),
                }
            ],
            "recommendation": "Enter a complete URL such as https://example.com and try again.",
            "disclaimer": (
                "Analysis is heuristic and string-based only. No external request was made "
                "to this URL, and no result guarantees complete safety."
            ),
        }

    indicators: list[dict[str, Any]] = []
    risk_score = 0

    # 1. Scheme / HTTPS check
    uses_https = scheme == "https"
    if has_scheme and scheme not in VALID_SCHEMES:
        pts = 35
        risk_score += pts
        _add_indicator(
            indicators,
            "UNUSUAL_SCHEME",
            f"Unusual URL scheme ({scheme}:)",
            "high",
            pts,
            "Legitimate web links typically use http:// or https://. Unusual schemes may launch "
            "scripts or unexpected local handlers.",
        )
    elif not uses_https:
        pts = 12
        risk_score += pts
        _add_indicator(
            indicators,
            "NO_HTTPS",
            "Does not use HTTPS",
            "low",
            pts,
            "The URL uses HTTP or omits HTTPS. Unencrypted traffic can be intercepted. "
            "Note: HTTPS only encrypts the connection and does NOT prove a site is legitimate.",
        )

    # 2. IP address as hostname
    if _is_ip_address(hostname):
        pts = 30
        risk_score += pts
        _add_indicator(
            indicators,
            "IP_HOSTNAME",
            "Uses an IP address instead of a domain name",
            "high",
            pts,
            "Legitimate services rarely ask users to sign in via a raw IP address. "
            "Attackers use IPs to bypass domain-based checks.",
        )

    # 3. Excessive URL length
    if len(url) > 150:
        pts = 18
        risk_score += pts
        _add_indicator(
            indicators,
            "VERY_LONG_URL",
            f"Very long URL ({len(url)} characters)",
            "medium",
            pts,
            "Long URLs are often used to hide the true hostname or embed tracking/obfuscation data.",
        )
    elif len(url) > 75:
        pts = 8
        risk_score += pts
        _add_indicator(
            indicators,
            "LONG_URL",
            f"Above-average URL length ({len(url)} characters)",
            "low",
            pts,
            "Longer URLs merit a closer look at the actual domain before the first '/'.",
        )

    # 4. URL shortener
    base_host = hostname[4:] if hostname.startswith("www.") else hostname
    if base_host in URL_SHORTENERS:
        pts = 22
        risk_score += pts
        _add_indicator(
            indicators,
            "URL_SHORTENER",
            f"URL shortener detected ({base_host})",
            "medium",
            pts,
            "Shortened links conceal the final destination. Expand or verify them cautiously "
            "before clicking, especially in unexpected messages.",
        )

    # 5. '@' symbol in URL (authority confusion)
    if "@" in url.split("?")[0].split("#")[0]:
        pts = 30
        risk_score += pts
        _add_indicator(
            indicators,
            "AT_SYMBOL",
            "Contains '@' symbol in URL authority/path",
            "high",
            pts,
            "Text before '@' in a URL can be ignored by browsers as user info, misleading "
            "users about the real destination host.",
        )

    # 6. Excessive subdomains
    if not _is_ip_address(hostname):
        labels = [lbl for lbl in hostname.split(".") if lbl]
        subdomain_count = max(0, len(labels) - 2)
        if subdomain_count >= 3:
            pts = 20
            risk_score += pts
            _add_indicator(
                indicators,
                "EXCESSIVE_SUBDOMAINS",
                f"Excessive subdomains ({subdomain_count} levels)",
                "medium",
                pts,
                "Phishing sites frequently stack subdomains (e.g., login.bank.example.evil.com) "
                "to make the real domain harder to spot.",
            )
        elif subdomain_count == 2 and not base_host.endswith((".co.uk", ".co.in", ".gov.in", ".ac.in", ".org.uk")):
            pts = 8
            risk_score += pts
            _add_indicator(
                indicators,
                "MULTIPLE_SUBDOMAINS",
                "Multiple subdomains present",
                "low",
                pts,
                "Check the rightmost two domain labels carefully—that is the actual registered domain.",
            )

        # 7. High-risk TLD
        tld = labels[-1] if labels else ""
        if tld in HIGH_RISK_TLDS:
            pts = 12
            risk_score += pts
            _add_indicator(
                indicators,
                "UNCOMMON_TLD",
                f"Uncommon or frequently abused TLD (.{tld})",
                "low",
                pts,
                f"The top-level domain '.{tld}' is frequently seen in low-cost disposable domains. "
                "This alone does not prove phishing, but warrants extra scrutiny.",
            )

        # 8. Punycode / IDN homograph risk
        if "xn--" in hostname:
            pts = 24
            risk_score += pts
            _add_indicator(
                indicators,
                "PUNYCODE_IDN",
                "Punycode / internationalized domain detected (xn--)",
                "high",
                pts,
                "Punycode domains can be used in homograph attacks where look-alike characters "
                "mimic trusted brands.",
            )

        # 9. Hyphenated / deceptive hostname
        hyphen_count = hostname.count("-")
        if hyphen_count >= 3:
            pts = 14
            risk_score += pts
            _add_indicator(
                indicators,
                "MANY_HYPHENS",
                f"Many hyphens in hostname ({hyphen_count})",
                "medium",
                pts,
                "Domains packed with hyphens (e.g., secure-bank-login-verify.com) are a common "
                "phishing pattern.",
            )

        # 10. Brand keyword impersonation in subdomain or hyphenated host
        reg_domain = ".".join(labels[-2:]) if len(labels) >= 2 else hostname
        subdomain_part = ".".join(labels[:-2]) if len(labels) > 2 else ""
        for brand in BRAND_IMPERSONATION_TERMS:
            if brand in subdomain_part or (brand in hostname and reg_domain != f"{brand}.com" and "-" in hostname):
                pts = 20
                risk_score += pts
                _add_indicator(
                    indicators,
                    "BRAND_PATTERN",
                    f"Possible brand name mimicry ('{brand}')",
                    "high",
                    pts,
                    f"The term '{brand}' appears in a subdomain or hyphenated hostname rather than "
                    "the primary official domain.",
                )
                break

    # 11. Suspicious keywords in URL
    decoded_url = unquote(url).lower()
    matched_keywords = [
        kw for kw in SUSPICIOUS_KEYWORDS if re.search(rf"(?<![a-z]){re.escape(kw)}(?![a-z])", decoded_url)
    ]
    if matched_keywords:
        kw_count = len(matched_keywords)
        pts = min(24, 6 * kw_count)
        risk_score += pts
        sample = ", ".join(matched_keywords[:5])
        _add_indicator(
            indicators,
            "SUSPICIOUS_KEYWORDS",
            f"Suspicious keywords detected ({sample})",
            "medium" if kw_count >= 2 else "low",
            pts,
            "Phishing URLs commonly include urgency or credential-related words such as "
            "'login', 'verify', 'secure', or 'account' to lure users.",
        )

    # 12. Unusual port
    if port is not None and port not in (80, 443):
        pts = 15
        risk_score += pts
        _add_indicator(
            indicators,
            "UNUSUAL_PORT",
            f"Non-standard port specified (:{port})",
            "medium",
            pts,
            "Most legitimate public websites run on default ports 80 (HTTP) or 443 (HTTPS).",
        )

    # 13. Heavy percent encoding
    percent_encoded = len(re.findall(r"%[0-9a-fA-F]{2}", url))
    if percent_encoded >= 4:
        pts = 12
        risk_score += pts
        _add_indicator(
            indicators,
            "EXCESSIVE_ENCODING",
            f"Heavy URL encoding detected ({percent_encoded} sequences)",
            "medium",
            pts,
            "Excessive percent-encoding can obscure the true path or parameters of a link.",
        )

    # 14. Double slash in path
    if "//" in parsed.path:
        pts = 12
        risk_score += pts
        _add_indicator(
            indicators,
            "DOUBLE_SLASH_PATH",
            "Contains '//' inside the URL path",
            "low",
            pts,
            "An extra '//' in the path can sometimes indicate an open redirect or obfuscated URL.",
        )

    risk_score = max(0, min(100, risk_score))

    if risk_score >= 55:
        verdict = "POTENTIALLY PHISHING"
        recommendation = (
            "Avoid clicking this link or entering any credentials. Verify the request directly "
            "through the organization's official website or app."
        )
    elif risk_score >= 25:
        verdict = "SUSPICIOUS"
        recommendation = (
            "Proceed with caution. Carefully verify the actual domain name, sender identity, "
            "and context before opening this link."
        )
    else:
        verdict = "SAFE-LOOKING"
        recommendation = (
            "No major heuristic red flags were found in the URL string. However, always stay "
            "alert—check the sender and never share sensitive information unexpectedly."
        )

    return {
        "valid": True,
        "risk_score": risk_score,
        "verdict": verdict,
        "hostname": hostname,
        "scheme": scheme or "none",
        "uses_https": uses_https,
        "indicators": indicators,
        "recommendation": recommendation,
        "disclaimer": (
            "Heuristic string analysis only: this tool does NOT fetch, visit, or scan the "
            "target server, and cannot guarantee that any URL is completely safe."
        ),
    }
