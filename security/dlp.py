"""DLP detection and redaction for synthetic AgentShield demo data."""
from __future__ import annotations

import re
from typing import Any


_PATTERNS: list[tuple[str, re.Pattern[str], str | None]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            re.I,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "EMAIL",
        re.compile(
            r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w-])",
            re.I,
        ),
        "[REDACTED_EMAIL]",
    ),
    (
        "INDIAN_PHONE",
        re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
    (
        "PAN",
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.I),
        "[REDACTED_PAN]",
    ),
    (
        "AADHAAR",
        re.compile(r"(?<!\d)(?:\d{4}[ -]?){2}\d{4}(?![ -]?\d)"),
        "[REDACTED_AADHAAR]",
    ),
    (
        "API_KEY",
        re.compile(
            r"\b(?:"
            r"sk-[A-Za-z0-9_-]{8,}|"
            r"AIza[A-Za-z0-9_-]{20,}|"
            r"gh[pousr]_[A-Za-z0-9]{20,}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,}|"
            r"AKIA[0-9A-Z]{16}"
            r")\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.I),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        "PASSWORD_VALUE",
        re.compile(
            r"(?i)\b(password|passwd|pwd)\s*[:=]\s*"
            r"([\"']?)([^\s,;\"']{4,})\2"
        ),
        None,
    ),
    (
        "GENERIC_SECRET_VALUE",
        re.compile(
            r"(?i)\b(api[_ -]?key|access[_ -]?token|client[_ -]?secret)"
            r"\s*[:=]\s*([\"']?)([A-Za-z0-9_./+=-]{8,})\2"
        ),
        None,
    ),
]

# A possible card number must pass the Luhn check before redaction.
_CARD_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _is_redaction_placeholder(value: str) -> bool:
    return bool(re.fullmatch(r"\[REDACTED_[A-Z0-9_]+\]", value, re.I))


def _luhn_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]

    if not 13 <= len(digits) <= 19:
        return False

    checksum = 0
    parity = len(digits) % 2

    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit

    return checksum % 10 == 0


def scan_and_redact(text: str) -> dict[str, Any]:
    """Detect configured sensitive values and return redacted text."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    redacted = text
    counts: dict[str, int] = {}

    # Detect cards BEFORE Aadhaar, otherwise the last 12 digits of a
    # 16-digit card could be mistaken for an Aadhaar-like number.
    def replace_card(match: re.Match[str]) -> str:
        candidate = match.group(0)

        if _luhn_valid(candidate):
            counts["PAYMENT_CARD"] = counts.get("PAYMENT_CARD", 0) + 1
            return "[REDACTED_PAYMENT_CARD]"

        return candidate

    redacted = _CARD_PATTERN.sub(replace_card, redacted)

    for kind, pattern, replacement in _PATTERNS:
        if kind in {"PASSWORD_VALUE", "GENERIC_SECRET_VALUE"}:

            def replace_labelled(
                match: re.Match[str],
                secret_type: str = kind,
            ) -> str:
                label = match.group(1)
                secret_value = match.group(3)

                if _is_redaction_placeholder(secret_value):
                    return match.group(0)

                counts[secret_type] = counts.get(secret_type, 0) + 1
                return f"{label}=[REDACTED_{secret_type}]"

            redacted = pattern.sub(replace_labelled, redacted)

        else:
            assert replacement is not None
            found = list(pattern.finditer(redacted))

            if found:
                counts[kind] = counts.get(kind, 0) + len(found)
                redacted = pattern.sub(replacement, redacted)

    findings = [
        {"type": kind, "count": count}
        for kind, count in sorted(counts.items())
    ]

    total = sum(counts.values())

    return {
        "contains_sensitive_data": total > 0,
        "redacted": redacted != text,
        "findings": findings,
        "finding_count": total,
        "redacted_text": redacted,
        "reason": (
            "Sensitive values were detected and redacted."
            if total
            else "No configured sensitive-data patterns were detected."
        ),
    }


scan_text = scan_and_redact

def scan_and_redact_object(value: Any, max_depth: int = 12) -> dict[str, Any]:
    """Recursively scan and redact sensitive strings in JSON-like data.

    Returns the transformed object with aggregated finding counts.
    Dictionary keys are treated as schema identifiers; values are scanned.

    The gateway must use redacted_value rather than the original object
    whenever redaction is required.
    """
    import math

    if type(max_depth) is not int or not 1 <= max_depth <= 50:
        raise ValueError("max_depth must be an integer between 1 and 50.")

    totals: dict[str, int] = {}
    affected_paths: list[str] = []

    def walk(item: Any, path: str, depth: int) -> Any:
        if depth > max_depth:
            raise ValueError("Payload nesting exceeds the maximum depth.")

        if isinstance(item, str):
            result = scan_and_redact(item)

            for finding in result["findings"]:
                kind = finding["type"]
                totals[kind] = totals.get(kind, 0) + finding["count"]

            if result["contains_sensitive_data"]:
                affected_paths.append(path)

            return result["redacted_text"]

        if isinstance(item, dict):
            output = {}

            for key, child in item.items():
                if not isinstance(key, str):
                    raise TypeError("Payload dictionary keys must be strings.")

                output[key] = walk(
                    child,
                    f"{path}.{key}",
                    depth + 1,
                )

            return output

        if isinstance(item, list):
            return [
                walk(child, f"{path}[{index}]", depth + 1)
                for index, child in enumerate(item)
            ]

        if item is None or isinstance(item, (bool, int)):
            return item

        if isinstance(item, float) and math.isfinite(item):
            return item

        raise TypeError(
            f"Unsupported payload value at {path}: {type(item).__name__}"
        )

    redacted_value = walk(value, "$", 0)

    findings = [
        {"type": kind, "count": count}
        for kind, count in sorted(totals.items())
    ]

    total = sum(totals.values())

    return {
        "contains_sensitive_data": total > 0,
        "redacted": bool(affected_paths),
        "findings": findings,
        "finding_count": total,
        "redacted_value": redacted_value,
        "affected_paths": affected_paths,
        "reason": (
            "Sensitive values were detected and redacted in structured data."
            if total
            else "No configured sensitive-data patterns were detected."
        ),
    }
