"""WireGuard cryptographic helpers (standard library only).

* X25519 public-key derivation (RFC 7748) so that an interface ``PrivateKey``
  found in a configuration can be turned into its public key for correlation.
  This implementation is *not* constant-time; it is meant for offline
  forensic analysis only, never for live key agreement.
* ``mac1`` computation/verification (WireGuard whitepaper, section 5.4.4):

      mac1 = MAC(HASH(LABEL_MAC1 || S_pub_receiver), msg_alpha)
      HASH = BLAKE2s-256, MAC = keyed BLAKE2s-128, LABEL_MAC1 = "mac1----"

  For a Handshake Initiation (148 bytes) msg_alpha is bytes 0..115 and the key
  is the *responder's* static public key. For a Handshake Response (92 bytes)
  msg_alpha is bytes 0..59 and the key is the *initiator's* static public key.
  A match proves - without any private key - that the packet was addressed to
  the holder of that public key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re

LABEL_MAC1 = b"mac1----"

MSG_INITIATION = 1
MSG_RESPONSE = 2
MSG_COOKIE = 3
MSG_TRANSPORT = 4

INITIATION_LEN = 148
RESPONSE_LEN = 92
COOKIE_LEN = 64
MAC1_OFFSET = {MSG_INITIATION: 116, MSG_RESPONSE: 60}

_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")


def is_wg_key(text: str) -> bool:
    return bool(_KEY_RE.match(text.strip()))


def decode_key(text: str) -> bytes | None:
    text = text.strip()
    if not is_wg_key(text):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 32 else None


def encode_key(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


# --- X25519 -----------------------------------------------------------------
_P = 2**255 - 19
_A24 = 121665


def _x25519(k: bytes, u: bytes) -> bytes:
    kb = bytearray(k)
    kb[0] &= 248
    kb[31] &= 127
    kb[31] |= 64
    scalar = int.from_bytes(kb, "little")
    ub = bytearray(u)
    ub[31] &= 127
    x1 = int.from_bytes(ub, "little") % _P
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        bit = (scalar >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def public_from_private(private_b64: str) -> str | None:
    raw = decode_key(private_b64)
    if raw is None:
        return None
    return encode_key(_x25519(raw, (9).to_bytes(32, "little")))


# --- mac1 ---------------------------------------------------------------------
def mac1_key(public_raw: bytes) -> bytes:
    return hashlib.blake2s(LABEL_MAC1 + public_raw).digest()


def compute_mac1(public_raw: bytes, msg_alpha: bytes) -> bytes:
    return hashlib.blake2s(msg_alpha, digest_size=16, key=mac1_key(public_raw)).digest()


class Mac1Matcher:
    """Pre-computes mac1 keys for a set of candidate public keys."""

    def __init__(self, public_keys_b64: list[str]):
        self._keys: list[tuple[str, bytes]] = []
        for k in public_keys_b64:
            raw = decode_key(k)
            if raw is not None:
                self._keys.append((k, mac1_key(raw)))

    def __len__(self) -> int:
        return len(self._keys)

    def match(self, payload: bytes) -> str | None:
        """Return the base64 public key the handshake message was addressed to."""
        if not payload:
            return None
        mtype = payload[0]
        off = MAC1_OFFSET.get(mtype)
        if off is None or len(payload) < off + 16:
            return None
        alpha, mac1 = payload[:off], payload[off:off + 16]
        for b64, key in self._keys:
            if hashlib.blake2s(alpha, digest_size=16, key=key).digest() == mac1:
                return b64
        return None


# --- redaction ----------------------------------------------------------------
SECRET_FIELDS = {"privatekey", "presharedkey", "private-key", "preshared-key", "secret_key", "secretkey"}


def redact_value(value: str) -> str:
    value = value.strip()
    if not value:
        return value
    fp = hashlib.sha256(value.encode()).hexdigest()[:8]
    return f"<REDACTED sha256:{fp}>"


def redact_text(text: str) -> str:
    """Redact secret key assignments in WireGuard / NetworkManager / wg dump text."""
    def repl(m: re.Match) -> str:
        return f"{m.group(1)}{redact_value(m.group(2))}"
    return re.sub(
        r"(?im)^(\s*(?:PrivateKey|PresharedKey|private-key|preshared-key|secret_key)\s*[=:]\s*)(\S+)",
        repl,
        text,
    )


def redact_inline(text: str) -> str:
    """Mask named WireGuard secrets appearing inside commands or log records."""
    pattern = (r"(?i)(\b(?:privatekey|presharedkey|private-key|preshared-key|"
               r"secret_key|secretkey)\b\s*(?:=|:|\s)\s*)(\S+)")
    return re.sub(pattern, lambda m: m.group(1) + redact_value(m.group(2)), text)
