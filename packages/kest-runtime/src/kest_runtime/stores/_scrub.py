from __future__ import annotations

import re

_URL_USERINFO_RE = re.compile(r"(?i)((?:https?|postgres(?:ql)?)://)([^/\s?#\"']+)@")
_URL_QUERY_RE = re.compile(r"(?i)((?:https?|postgres(?:ql)?)://[^\s?#\"']+)\?[^\s\"']*")
_URL_FRAGMENT_RE = re.compile(r"(?i)((?:https?|postgres(?:ql)?)://[^\s?#\"']+)#[^\s\"']*")
_AUTH_HEADER_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(["']?authorization["']?\s*[:=]\s*)"""
    r"""(?:"[^"]*"|'[^']*'|(?:(?:bearer|basic|token|apikey|api_key)\s+)?[^\s,;"'}\]]+)"""
)
_BEARER_RE = re.compile(r"""(?i)\b(bearer\s+|basic\s+)(?:"[^"]*"|'[^']*'|[^\s,;"'}\]]+)""")
_SECRET_KV_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])"""
    r"""(["']?(?:x-)?(?:api[_-]?key|access[_-]?token|token|secret|password|passfile|sslpassword|sslkey)["']?\s*[:=]\s*)"""
    r"""(?:"[^"]*"|'[^']*'|[^\s,;"'&}\]]+)"""
)


def scrub_store_error(message: str) -> str:
    """Scrub URL credentials, query/fragment strings, libpq keys, and auth headers from error text."""
    cleaned = message.replace("\r", " ").replace("\n", " ").strip()
    cleaned = _URL_USERINFO_RE.sub(r"\1***@", cleaned)
    cleaned = _URL_QUERY_RE.sub(r"\1?<redacted>", cleaned)
    cleaned = _URL_FRAGMENT_RE.sub(r"\1#<redacted>", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _BEARER_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1<redacted>", cleaned)
    if len(cleaned) > 512:
        cleaned = cleaned[:509] + "..."
    return cleaned


__all__ = ["scrub_store_error"]
