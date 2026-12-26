"""Pure heuristic password strength analyzer.

Privacy guarantee:
- Passwords are analyzed strictly in memory.
- Passwords are never stored, logged, cached, or transmitted externally.
- The returned dictionary never echoes the raw password back to the caller.
"""

from __future__ import annotations

import math
import re
from typing import Any

# Curated subset of extremely common weak passwords (lowercase comparison).
COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "password",
        "password1",
        "password123",
        "qwerty",
        "qwerty123",
        "qwertyuiop",
        "abc123",
        "admin",
        "admin123",
        "letmein",
        "welcome",
        "welcome1",
        "monkey",
        "dragon",
        "master",
        "sunshine",
        "princess",
        "football",
        "shadow",
        "iloveyou",
        "trustno1",
        "passw0rd",
        "p@ssword",
        "p@ssw0rd",
        "india123",
        "college123",
        "test1234",
        "changeme",
        "000000",
        "111111",
        "654321",
        "987654321",
        "qwerty1",
        "baseball",
        "superman",
        "batman",
    }
)

KEYBOARD_PATTERNS: tuple[str, ...] = (
    "qwerty",
    "asdfgh",
    "zxcvbn",
    "qazwsx",
    "1qaz2wsx",
    "poiuyt",
    "lkjhgf",
    "mnbvcx",
)

SEQUENTIAL_ALPHA = "abcdefghijklmnopqrstuvwxyz"
SEQUENTIAL_DIGITS = "0123456789"


def _has_sequence(text: str, sequence: str, min_len: int = 4) -> bool:
    """Detect ascending or descending runs of length >= min_len."""
    lowered = text.lower()
    rev = sequence[::-1]
    for i in range(len(sequence) - min_len + 1):
        chunk = sequence[i : i + min_len]
        if chunk in lowered or rev[i : i + min_len] in lowered:
            return True
    return False


def _has_repeated_chars(text: str, run_len: int = 3) -> bool:
    """Detect 3 or more identical consecutive characters (e.g., 'aaa', '111')."""
    return bool(re.search(r"(.)\1{" + str(run_len - 1) + r",}", text))


def _has_repeated_pattern(text: str) -> bool:
    """Detect simple repeated substrings like 'abcabc' or '121212'."""
    if len(text) < 6:
        return False
    return bool(re.search(r"^(.{2,6})\1+$", text.lower()))


def _estimate_entropy_bits(password: str) -> float:
    """Rough pool-size entropy estimate in bits (heuristic only)."""
    if not password:
        return 0.0
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() and not c.isspace() for c in password):
        pool += 32
    if any(c.isspace() for c in password):
        pool += 1
    if any(ord(c) > 127 for c in password):
        pool += 64
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 1)


def analyze_password(password: str) -> dict[str, Any]:
    """Evaluate password strength using deterministic heuristics.

    Returns a JSON-serializable report containing score (0-100),
    classification (Weak / Medium / Strong), checklist flags,
    detected issues, and improvement suggestions.
    """
    if not isinstance(password, str):
        raise ValueError("Password must be a string.")

    length = len(password)
    if length == 0:
        return {
            "score": 0,
            "strength": "Weak",
            "entropy_bits": 0.0,
            "length": 0,
            "checks": {
                "min_length": False,
                "strong_length": False,
                "uppercase": False,
                "lowercase": False,
                "digit": False,
                "special": False,
                "no_common_pattern": True,
            },
            "issues": ["No password entered."],
            "suggestions": [
                "Use at least 12 characters mixing uppercase, lowercase, numbers, and symbols, "
                "or choose a long multi-word passphrase."
            ],
            "limitation_note": (
                "This score is a local heuristic estimate and does not check real-world "
                "breach databases or guarantee resistance against all attacks."
            ),
        }

    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() and not c.isspace() for c in password)
    has_unicode = any(ord(c) > 127 for c in password)
    has_space = any(c.isspace() for c in password)

    lowered = password.lower().strip()
    is_common = lowered in COMMON_PASSWORDS
    has_keyboard = any(pat in lowered for pat in KEYBOARD_PATTERNS)
    has_alpha_seq = _has_sequence(lowered, SEQUENTIAL_ALPHA, 4)
    has_digit_seq = _has_sequence(lowered, SEQUENTIAL_DIGITS, 4)
    has_repeats = _has_repeated_chars(password, 3)
    has_repeat_block = _has_repeated_pattern(password)
    has_year_suffix = bool(re.search(r"(19\d{2}|20\d{2})$", password)) and length <= 12

    # Base score (max 100 before penalties)
    score = 0

    # Length contribution (up to 40 points)
    if length >= 20:
        score += 40
    elif length >= 16:
        score += 36
    elif length >= 12:
        score += 28
    elif length >= 8:
        score += 18
    elif length >= 5:
        score += 8
    else:
        score += 3

    # Character diversity contribution (up to 44 points)
    variety_count = sum([has_upper, has_lower, has_digit, has_special])
    if has_upper:
        score += 10
    if has_lower:
        score += 10
    if has_digit:
        score += 10
    if has_special:
        score += 14

    # Bonus for diversity, unicode, or passphrase length
    if variety_count == 4:
        score += 8
    elif variety_count == 3:
        score += 4
    if has_unicode:
        score += 4
    if length >= 16 and has_space:
        score += 6

    issues: list[str] = []
    suggestions: list[str] = []

    # Penalties for predictable patterns
    no_common_pattern = True
    if is_common:
        score -= 55
        no_common_pattern = False
        issues.append("Matches a widely used common password.")
        suggestions.append("Avoid well-known passwords; create a unique passphrase instead.")

    if has_keyboard:
        score -= 20
        no_common_pattern = False
        issues.append("Contains a predictable keyboard sequence (e.g., 'qwerty').")
        suggestions.append("Replace keyboard walks with unrelated words or random characters.")

    if has_alpha_seq:
        score -= 15
        no_common_pattern = False
        issues.append("Contains an alphabetical sequence (e.g., 'abcd').")
        suggestions.append("Avoid sequential letters.")

    if has_digit_seq:
        score -= 15
        no_common_pattern = False
        issues.append("Contains a sequential number pattern (e.g., '1234').")
        suggestions.append("Avoid consecutive digits like '1234' or '9876'.")

    if has_repeats:
        score -= 12
        no_common_pattern = False
        issues.append("Contains repeated identical characters (e.g., 'aaa' or '111').")
        suggestions.append("Break up repeated characters with varied symbols or words.")

    if has_repeat_block:
        score -= 15
        no_common_pattern = False
        issues.append("Follows a simple repeated pattern.")
        suggestions.append("Use non-repeating characters or distinct random words.")

    if has_year_suffix and not is_common:
        score -= 8
        issues.append("Ends with a common 4-digit year pattern.")
        suggestions.append("Avoid appending birth years or recent years at the end.")

    # Missing character classes / length guidance
    if length < 8:
        issues.append("Password is shorter than 8 characters.")
        suggestions.append("Increase length to at least 12 characters.")
    elif length < 12:
        suggestions.append("Extending to 12+ characters significantly improves resistance to guessing.")

    if not has_upper:
        suggestions.append("Add uppercase letters (A–Z).")
    if not has_lower:
        suggestions.append("Add lowercase letters (a–z).")
    if not has_digit:
        suggestions.append("Add digits (0–9).")
    if not has_special:
        suggestions.append("Add special characters (e.g., !, @, #, $, %, ^, &).")

    # Clamp score to [0, 100]
    score = max(0, min(100, score))

    # Ensure common passwords never appear Strong
    if is_common:
        score = min(score, 20)

    if score < 40:
        strength = "Weak"
    elif score < 70:
        strength = "Medium"
    else:
        strength = "Strong"

    if not suggestions and strength == "Strong":
        suggestions.append(
            "Good structure! Use a unique password for every account and enable "
            "Multi-Factor Authentication (MFA)."
        )

    return {
        "score": score,
        "strength": strength,
        "entropy_bits": _estimate_entropy_bits(password),
        "length": length,
        "checks": {
            "min_length": length >= 8,
            "strong_length": length >= 12,
            "uppercase": has_upper,
            "lowercase": has_lower,
            "digit": has_digit,
            "special": has_special,
            "no_common_pattern": no_common_pattern,
        },
        "issues": issues,
        "suggestions": suggestions,
        "limitation_note": (
            "Heuristic estimate only: this tool evaluates structure locally and does not "
            "query external breach databases or guarantee immunity from targeted attacks."
        ),
    }
