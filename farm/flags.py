"""Flag recognition, extraction and normalization.

The default patterns intentionally cover the formats seen in Russian A/D
writeups and common CTF conventions.  A service-specific format can be added
through ``flags.patterns`` in config/event.yaml.  ``normalize`` additionally
unwraps VolgaCTF ES256 capsules (the payload is base64url JSON).
"""

from __future__ import annotations

import base64
import html
import json
import re
from collections.abc import Iterable
from typing import Any

# Ordered from most specific to broadest.  Explicit prefixes reduce false positives.
DEFAULT_PATTERNS: tuple[str, ...] = (
    r"(?i)\b(?:flag|ctf|ctfcup|nskctf|volgactf|ctfzone|uctf|ugra|taskctf|mctf|bricsctf|standoff)\{[^{}\r\n]{4,256}\}",
    r"\b[A-Z]{2,16}\d{0,5}_[A-Za-z0-9]{16,128}\b",
    # ForcAD default: first letter of the service + 30 uppercase/digit chars + '='.
    r"\b[A-Z][A-Z0-9]{30}=(?![A-Za-z0-9+/=])",
    r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}=(?![0-9a-fA-F])",
    r"\b[A-Za-z][A-Za-z0-9_]{1,24}\{[A-Za-z0-9_+./:=-]{6,256}\}",
)


def decode_volga_capsule(value: str) -> str | None:
    """Return the inner flag from a ``VolgaCTF{<ES256 JWT>}`` capsule.

    Reading the payload does not require verifying the signature: the ACS
    signature only proves the capsule was produced by the checksystem.  If the
    value is not a JWT capsule, return None.
    """
    value = value.strip()
    prefix = "VolgaCTF{"
    if not (value.startswith(prefix) and value.endswith("}")):
        return None
    inner = value[len(prefix) : -1]
    parts = inner.split(".")
    if len(parts) != 3:
        return None
    try:
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")))
    except Exception:
        return None
    if isinstance(payload, dict) and isinstance(payload.get("flag"), str):
        return payload["flag"]
    return None


def normalize_flag(raw: Any) -> str | None:
    """Clean one candidate flag without changing its meaningful characters."""
    if raw is None:
        return None
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8", errors="strict")
        except Exception:
            return None
    # HTML/JSON escaping is common in error pages and API wrappers; unescape
    # before removing surrounding quotes so &quot;flag{...}&quot; works.
    value = html.unescape(str(raw)).strip()
    for _ in range(2):
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'`":
            value = value[1:-1].strip()
        else:
            break
    if not value:
        return None
    capsule_flag = decode_volga_capsule(value)
    if capsule_flag:
        value = capsule_flag.strip()
    if len(value) < 6 or len(value) > 2048:
        return None
    if any(ord(ch) < 32 for ch in value):
        return None
    return value


def looks_like_flag(value: str) -> bool:
    """Best-effort shape guard used when a plugin emits an explicit value."""
    if not value or len(value) < 6 or len(value) > 2048:
        return False
    if any(ch.isspace() for ch in value):
        return False
    if "<" in value and ">" in value:
        return False
    return True


class FlagExtractor:
    def __init__(self, patterns: Iterable[str] | None = None, *, extra: Iterable[str] | None = None):
        self.patterns: list[re.Pattern[str]] = []
        for text in list(patterns or []) + list(extra or []):
            try:
                self.patterns.append(re.compile(text))
            except re.error as exc:
                raise ValueError(f"Invalid flag pattern {text!r}: {exc}") from exc

    @classmethod
    def from_config(cls, flags_cfg: dict[str, Any] | None) -> "FlagExtractor":
        flags_cfg = flags_cfg or {}
        extra = flags_cfg.get("patterns") or []
        if flags_cfg.get("only_custom_patterns"):
            return cls(extra)
        return cls(DEFAULT_PATTERNS, extra=extra)

    def extract(self, text: Any) -> list[str]:
        """Extract all unique candidates from arbitrary text, preserving order."""
        if text is None:
            return []
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="replace")
        if not isinstance(text, str):
            text = str(text)
        text = html.unescape(text)
        found: list[str] = []
        seen: set[str] = set()
        for pattern in self.patterns:
            for match in pattern.finditer(text):
                value = match.group(0)
                if value.startswith("VolgaCTF{"):
                    decoded = decode_volga_capsule(value)
                    if decoded:
                        value = decoded
                value = normalize_flag(value) or ""
                if value and value not in seen and looks_like_flag(value):
                    seen.add(value)
                    found.append(value)
        return found

    def extract_one(self, text: Any) -> str | None:
        values = self.extract(text)
        return values[0] if values else None
