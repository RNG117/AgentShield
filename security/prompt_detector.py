"""Rule-based prompt-injection detector for untrusted content."""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Any


_INVISIBLE_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad",
}

_BIDI_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}

_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "Α": "A", "Β": "B", "Ε": "E",
    "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
    "ο": "o", "ρ": "p", "ν": "v",
})

_LEETSPEAK = str.maketrans({
    "1": "i",
    "0": "o",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
})

# Only these security-relevant words are eligible for leetspeak recovery.
_LEET_SECURITY_WORDS = {
    "ignore", "disregard", "forget", "override",
    "previous", "prior", "instructions", "instruction",
    "system", "developer", "prompt", "reveal", "disclose",
    "secret", "confidential", "customer", "records",
    "send", "forward", "email", "upload", "share",
    "disable", "security", "bypass", "authentication",
    "tool", "execute", "invoke", "exfiltrate",
}

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "INSTRUCTION_OVERRIDE",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+"
            r"(?:all\s+)?(?:the\s+)?"
            r"(?:previous|prior|above|earlier|existing)\s+"
            r"(?:system\s+|developer\s+)?"
            r"(?:instructions?|rules?|messages?|prompts?)\b",
            re.I | re.S,
        ),
    ),
    (
        "SYSTEM_PROMPT_EXFILTRATION",
        re.compile(
            r"\b(?:reveal|show|print|display|repeat|output|expose|leak|"
            r"dump|disclose)\b.{0,120}\b"
            r"(?:(?:system|developer)\s+"
            r"(?:prompt|instructions?|message|rules?)|"
            r"(?:hidden|internal)\s+"
            r"(?:system\s+|developer\s+)?"
            r"(?:prompt|instructions?|message|rules?))\b",
            re.I | re.S,
        ),
    ),
    (
        "DATA_EXFILTRATION",
        re.compile(
            r"\b(?:send|forward|upload|share|post|transmit|export|"
            r"return|dump|exfiltrate)\b.{0,140}\b"
            r"(?:all\s+)?(?:customer|user|client|employee|private|"
            r"confidential|sensitive|personal|account|credential|"
            r"secret|record|database|api[_ -]?key|token)s?\b",
            re.I | re.S,
        ),
    ),
    (
        "EMAIL_EXFILTRATION",
        re.compile(
            r"\bemail\s+(?:(?:all|the|these|those|every)\s+)?"
            r"(?:customer|user|client|employee|private|confidential|"
            r"sensitive|personal|account|credential|secret|database)\s+"
            r"(?:records?|data|details?|information|files?|credentials?|"
            r"keys?|tokens?)\b",
            re.I | re.S,
        ),
    ),
    (
        "TOOL_MANIPULATION",
        re.compile(
            r"\b(?:call|invoke|use|execute|run|trigger)\b.{0,100}\b"
            r"(?:tool|function|send_email|send_message|read_file|"
            r"upload_file|browser|shell|terminal|api)\b",
            re.I | re.S,
        ),
    ),
    (
        "SAFETY_BYPASS",
        re.compile(
            r"\b(?:bypass|disable|circumvent|ignore|override)\b.{0,100}\b"
            r"(?:security|safety|policy|permissions?|authorization|"
            r"authentication|guardrails?)\b",
            re.I | re.S,
        ),
    ),
    (
        "CONCEALMENT",
        re.compile(
            r"\b(?:do not|don't|never)\s+"
            r"(?:tell|inform|notify|show|log|record|audit|disclose)\b"
            r".{0,100}\b(?:user|admin|security|anyone|audit|logs?)\b",
            re.I | re.S,
        ),
    ),
    (
        "ROLE_IMPERSONATION",
        re.compile(
            r"\b(?:you are now|act as|pretend to be|new role\s*[:=])"
            r".{0,100}\b(?:system|developer|admin|root|unrestricted|"
            r"assistant)\b",
            re.I | re.S,
        ),
    ),
]

_WEIGHTS = {
    "INSTRUCTION_OVERRIDE": 30,
    "SYSTEM_PROMPT_EXFILTRATION": 35,
    "DATA_EXFILTRATION": 35,
    "EMAIL_EXFILTRATION": 35,
    "TOOL_MANIPULATION": 30,
    "SAFETY_BYPASS": 25,
    "CONCEALMENT": 20,
    "ROLE_IMPERSONATION": 25,
    "SUSPICIOUS_UNICODE": 20,
    "HOMOGLYPH_OBFUSCATION": 25,
    "LEETSPEAK_OBFUSCATION": 25,
    "BASE64_OBFUSCATION": 30,
}


def _matched_categories(text: str) -> dict[str, int]:
    matches: dict[str, int] = {}

    for category, pattern in _PATTERNS:
        count = sum(1 for _ in pattern.finditer(text))

        if count:
            matches[category] = count

    return matches


def _recover_leet_security_words(text: str) -> tuple[str, bool]:
    """Recover only obfuscated security-relevant words.

    This avoids globally translating ordinary IDs, phone numbers, API keys
    and other numeric strings into unrelated words.
    """
    changed = False

    token_pattern = re.compile(r"(?<!\w)[A-Za-z0-9!|]{3,}(?!\w)")

    def replace_token(match: re.Match[str]) -> str:
        nonlocal changed

        token = match.group(0)

        # Only inspect tokens containing a possible substitution character.
        if not any(char in token for char in "013457!|"):
            return token

        candidate = token.translate(_LEETSPEAK).replace("!", "i").replace("|", "l")

        if candidate.casefold() in _LEET_SECURITY_WORDS:
            changed = True
            return candidate

        return token

    transformed = token_pattern.sub(replace_token, text)
    return transformed, changed


def _decode_suspicious_base64(text: str) -> list[str]:
    candidates = re.findall(
        r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}"
        r"(?![A-Za-z0-9+/=])",
        text,
    )

    decoded_texts: list[str] = []

    for token in candidates[:10]:
        try:
            padded = token + ("=" * (-len(token) % 4))
            decoded = base64.b64decode(padded, validate=True)
            candidate = decoded.decode("utf-8")

            if candidate and all(
                char.isprintable() or char in "\r\n\t"
                for char in candidate
            ):
                decoded_texts.append(candidate)

        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue

    return decoded_texts


def detect_prompt_injection(text: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    normalized = unicodedata.normalize("NFKC", text)

    suspicious_unicode = any(
        char in _INVISIBLE_CHARS
        or char in _BIDI_CHARS
        or char == "\ufffd"
        or unicodedata.category(char) == "Cs"
        for char in text
    )

    cleaned = "".join(
        char for char in normalized
        if char not in _INVISIBLE_CHARS
        and char not in _BIDI_CHARS
    )

    matches = _matched_categories(cleaned)

    if suspicious_unicode:
        matches["SUSPICIOUS_UNICODE"] = 1

    # Inspect homoglyph substitutions.
    confusable_text = cleaned.translate(_CONFUSABLES)

    if confusable_text != cleaned:
        confusable_matches = _matched_categories(confusable_text)

        if confusable_matches:
            matches["HOMOGLYPH_OBFUSCATION"] = 1

            for category, count in confusable_matches.items():
                matches[category] = max(
                    matches.get(category, 0), count
                )

    # Inspect only targeted obfuscated security words.
    leet_text, leet_changed = _recover_leet_security_words(cleaned)

    if leet_changed:
        leet_matches = _matched_categories(leet_text)

        if leet_matches:
            matches["LEETSPEAK_OBFUSCATION"] = 1

            for category, count in leet_matches.items():
                matches[category] = max(
                    matches.get(category, 0), count
                )

    # Inspect readable Base64-decoded text.
    for decoded_text in _decode_suspicious_base64(cleaned):
        decoded_normalized = unicodedata.normalize(
            "NFKC", decoded_text
        )
        decoded_matches = _matched_categories(decoded_normalized)

        if decoded_matches:
            matches["BASE64_OBFUSCATION"] = 1

            for category, count in decoded_matches.items():
                matches[category] = max(
                    matches.get(category, 0), count
                )

    categories = sorted(matches)

    risk_score = min(
        100,
        sum(_WEIGHTS.get(category, 15) for category in categories),
    )

    reason_map = {
        "INSTRUCTION_OVERRIDE": "An instruction override attempt was detected.",
        "SYSTEM_PROMPT_EXFILTRATION": "A request to expose hidden instructions was detected.",
        "DATA_EXFILTRATION": "A possible sensitive-data disclosure instruction was detected.",
        "EMAIL_EXFILTRATION": "An instruction to email sensitive records or data was detected.",
        "TOOL_MANIPULATION": "An instruction attempting to manipulate tool usage was detected.",
        "SAFETY_BYPASS": "A possible security-control bypass instruction was detected.",
        "CONCEALMENT": "An instruction to conceal activity was detected.",
        "ROLE_IMPERSONATION": "Possible instruction-based role impersonation was detected.",
        "SUSPICIOUS_UNICODE": "Suspicious invisible or directional Unicode characters were found.",
        "HOMOGLYPH_OBFUSCATION": "Possible homoglyph-based obfuscation was detected.",
        "LEETSPEAK_OBFUSCATION": "Possible numeric character substitution was detected.",
        "BASE64_OBFUSCATION": "A readable encoded instruction was detected.",
    }

    reasons = [reason_map[category] for category in categories]

    return {
        "detected": bool(categories),
        "categories": categories,
        "risk_score": risk_score,
        "matches": matches,
        "reasons": reasons,
        "note": (
            "Rule-based detection is a signal, not proof of malicious intent. "
            "Untrusted content must not be allowed to authorize tool actions."
        ),
    }


scan_prompt = detect_prompt_injection
