"""Fail-closed checks for secret material in externally supplied report JSON."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping, Sequence


_SECRET_FIELD_NAMES = {
    "privatekey", "privatekeybytes", "privatekeyhex", "presharedkey",
    "presharedkeybytes", "secret", "secretkey", "keymaterial",
    "clientsecret", "password", "passwd", "credential", "credentials",
    "accesstoken", "refreshtoken", "authtoken", "authorization",
}
_REDACTED = re.compile(
    r"^(?:<\s*redacted(?:\s+sha256:[0-9a-f]{8,64})?\s*>|"
    r"<redacted hook command>|redacted|removed|not retained|not exported|"
    r"sha256:[0-9a-f]{8,64})$",
    re.IGNORECASE,
)
_WG_KEY_ASSIGNMENT = re.compile(
    r"(?i)\b(?:private[\s_-]*key|preshared[\s_-]*key|psk|"
    r"client[\s_-]*secret)\s*[\"']?\s*[:=]\s*[\"']?"
    r"([A-Za-z0-9+/]{42,}={0,2})"
)
_BASE64_32 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
_PEM_PRIVATE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", re.IGNORECASE)
_OPENVPN_INLINE_KEY = re.compile(r"(?is)<(?:key|tls-auth|tls-crypt)>\s*\S.{16,}?</(?:key|tls-auth|tls-crypt)>")


def _normal_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _strings(value, path: str = ""):
    if isinstance(value, Mapping):
        for key, child in value.items():
            yield from _strings(child, f"{path}.{key}" if path else str(key))
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for index, child in enumerate(value):
            yield from _strings(child, f"{path}[{index}]")
    elif isinstance(value, str):
        yield path, value


def assert_redacted(case_data: dict, context_data: dict | None = None) -> None:
    """Reject unredacted secret fields and recognizable key material.

    The check is intentionally conservative. A public WireGuard key is allowed
    only when represented in a field explicitly named as public-key data in the
    case JSON; the same value may then be repeated in the narrative context.
    """
    if not isinstance(case_data, dict):
        raise ValueError("refusing to export: case JSON must be an object")
    if context_data is not None and not isinstance(context_data, dict):
        raise ValueError("refusing to export: report-context.json must contain an object")

    public_keys: set[str] = set()
    for path, value in _strings(case_data):
        field = path.rsplit(".", 1)[-1].split("[", 1)[0]
        normalized = _normal_key(field)
        if "public" in normalized and "key" in normalized:
            public_keys.add(value.strip())

    for label, document in (("case JSON", case_data), ("report context", context_data)):
        if document is None:
            continue
        for path, value in _strings(document):
            field = path.rsplit(".", 1)[-1].split("[", 1)[0]
            normalized = _normal_key(field)
            stripped = value.strip()
            if normalized in _SECRET_FIELD_NAMES and stripped and not _REDACTED.fullmatch(stripped):
                raise ValueError(f"refusing to export: {label} contains an unredacted secret field at {path}")
            if _PEM_PRIVATE.search(value) or _OPENVPN_INLINE_KEY.search(value):
                raise ValueError(f"refusing to export: {label} contains private-key material at {path}")
            assignment = _WG_KEY_ASSIGNMENT.search(value)
            if assignment and assignment.group(1) not in public_keys:
                raise ValueError(f"refusing to export: {label} contains a private-key assignment at {path}")
            for match in _BASE64_32.finditer(value):
                candidate = match.group(0)
                try:
                    decoded = base64.b64decode(candidate, validate=True)
                except (binascii.Error, ValueError):
                    continue
                if len(decoded) == 32 and candidate not in public_keys:
                    raise ValueError(f"refusing to export: {label} contains an unclassified 32-byte key at {path}")
