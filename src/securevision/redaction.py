"""Redaction of credentials and secrets from log output and diagnostics.

Covers URL-embedded credentials (rtsp://user:pass@host), key=value / key: value
secret pairs, and Authorization headers. Redaction is a defence-in-depth layer:
code must still avoid logging secrets in the first place.
"""

from __future__ import annotations

import logging
import re

MASK = "***REDACTED***"

_SECRET_KEY = r"(?:password|passwd|pwd|secret|token|api[_-]?key|credential)"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # scheme://user:password@host -> scheme://user:***@host.
    # Greedy up to the LAST '@' in the token so passwords containing '@' or '/' are fully masked.
    (re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:)[^\s]+(?=@)"), r"\g<scheme>" + MASK),
    # Authorization: Basic xxx / Bearer xxx
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:basic|bearer|digest)\s+)\S+"), r"\1" + MASK),
    # JSON-style: "password": "value"  (quoted key, quoted value)
    (re.compile(r'(?i)("[a-z_\-]*' + _SECRET_KEY + r'[a-z_\-]*"\s*:\s*)("(?:[^"\\]|\\.)*")'), r'\1"' + MASK + '"'),
    # password=..., passwd: ..., token=..., secret=..., api_key=... (optionally quoted value)
    (
        re.compile(r"(?i)\b([a-z_\-]*" + _SECRET_KEY + r"[a-z_\-]*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"),
        r"\1\2" + MASK,
    ),
)


def redact(text: str) -> str:
    """Return ``text`` with credential-like values replaced by a mask."""
    result = text
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


class RedactionFilter(logging.Filter):
    """Logging filter that redacts the rendered message of every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        rendered = record.getMessage()
        redacted = redact(rendered)
        if redacted != rendered:
            record.msg = redacted
            record.args = ()
        # Tracebacks can echo local variables or URLs; redact them too.
        if record.exc_info and record.exc_info[1] is not None:
            formatted = logging.Formatter().formatException(record.exc_info)
            record.exc_text = redact(formatted)
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        return True
