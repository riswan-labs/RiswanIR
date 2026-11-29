"""Integrity-protected offsets for authorized audit queries in the preview."""

import hmac
import json
from datetime import UTC, datetime
from secrets import token_bytes
from uuid import UUID

from riswan_platform.authorization.enforcement import AccessDenied

_KEY = token_bytes(32)
_VERSION = "v1"


def _tag(position: str, scope: tuple) -> str:
    normalized = [
        item.astimezone(UTC).isoformat() if isinstance(item, datetime) else item for item in scope
    ]
    payload = json.dumps((_VERSION, position, normalized), separators=(",", ":")).encode()
    return hmac.digest(_KEY, payload, "sha256").hex()


def issue_cursor(position: str | UUID | int, scope: tuple) -> str:
    position = str(position)
    return f"{_VERSION}.{position}.{_tag(position, scope)}"


def read_cursor(token: str, scope: tuple) -> str:
    version, _, remainder = token.partition(".")
    position, _, signature = remainder.partition(".")
    if (
        version != _VERSION
        or not 1 <= len(position) <= 36
        or len(signature) != 64
        or not signature.isascii()
        or not hmac.compare_digest(signature, _tag(position, scope))
    ):
        raise AccessDenied
    return position
