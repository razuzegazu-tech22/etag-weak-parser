"""RFC 9110 ETag and If-None-Match conditional request evaluator."""
from __future__ import annotations

import hashlib


def compute_strong_etag(payload: bytes) -> str:
    digest = hashlib.sha256(payload).hexdigest()[:24]
    return f'"{digest}"'


def normalize_etag(tag: str) -> tuple[bool, str]:
    s = tag.strip()
    weak = s.startswith("W/")
    if weak:
        s = s[2:].strip()
    return weak, s


def matches_if_none_match(header_value: str, current_etag: str) -> bool:
    if not header_value:
        return False
    _, cur_opaque = normalize_etag(current_etag)
    for item in header_value.split(","):
        tok = item.strip()
        if tok == "*":
            return True
        _, cand_opaque = normalize_etag(tok)
        if cand_opaque == cur_opaque:
            return True
    return False
