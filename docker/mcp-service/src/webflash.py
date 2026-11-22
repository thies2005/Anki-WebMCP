"""One-shot "flash" messages carried in a short-lived encrypted, signed cookie.

Used by the portal/admin POST handlers to show a notice on the NEXT GET
(post/redirect/get) without leaking state through query parameters. Kept in a
separate module from webauth.py (which is session/CSRF logic) using dedicated
domain-separated encryption and MAC keys derived from ``SESSION_SECRET`` (#20).

Cookie value (five ``|``-separated segments)::

    v2 | base64url(nonce) | base64url(ciphertext) | expiry_unix | base64url(mac)

where ciphertext encrypts JSON ``{"kind": kind, "message": message}`` using
SHA-256 CTR and Encrypt-then-MAC covers ``v2|nonce|ct|expiry|binding_hash``.
"""

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import List, Optional, Tuple

FLASH_COOKIE_NAME = "anki_flash"
FLASH_ENC_DOMAIN = b"anki-mcp/flash-enc/v2"
FLASH_MAC_DOMAIN = b"anki-mcp/flash-mac/v2"
FLASH_TTL_SECONDS = 60
FLASH_KINDS = ("info", "success", "error", "token")
_FLASH_VERSION = "v2"
_NONCE_BYTES = 16

# Keep the whole cookie comfortably under the ~4KB browsers tolerate. The only
# large-ish legit message is a raw MCP token (~43 chars), so 800 is generous;
# longer messages are a caller bug, not something to silently truncate.
MAX_FLASH_MESSAGE_CHARS = 800

FIELD_SEP = "|"
MAC_INPUT_SEP = "|"


def _b64encode(data: bytes) -> str:
    """base64url without padding, so the value is cookie/URL safe."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(data: str) -> bytes:
    """Inverse of _b64encode; re-adds stripped padding. Raises ValueError on bad input."""
    return base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True)


def _derive_flash_keys(session_secret: str) -> Tuple[bytes, bytes]:
    """Derive domain-separated encryption and MAC keys from ``session_secret``."""
    secret_bytes = session_secret.encode("utf-8")
    enc_key = hmac.new(secret_bytes, FLASH_ENC_DOMAIN, hashlib.sha256).digest()
    mac_key = hmac.new(secret_bytes, FLASH_MAC_DOMAIN, hashlib.sha256).digest()
    return enc_key, mac_key


def _ctr_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: List[bytes] = []
    counter = 0
    remaining = length
    while remaining > 0:
        blocks.append(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
        remaining -= 32
    return b"".join(blocks)[:length]


def _binding_digest(binding: str) -> str:
    if not binding:
        return ""
    return hashlib.sha256(binding.encode("utf-8")).hexdigest()


def issue_flash(
    session_secret: str,
    message: str,
    kind: str = "info",
    ttl_seconds: int = FLASH_TTL_SECONDS,
    *,
    binding: str = "",
) -> str:
    """Mint an encrypted, MAC-authenticated flash-cookie value.

    Raises ValueError for an unknown kind or an over-long message (caller bug —
    the cookie must stay small and the renderer only knows the fixed kinds).
    """
    if kind not in FLASH_KINDS:
        raise ValueError(f"Invalid flash kind {kind!r}: must be one of {FLASH_KINDS}")
    if not isinstance(message, str):
        raise ValueError("Flash message must be a string")
    if len(message) > MAX_FLASH_MESSAGE_CHARS:
        raise ValueError(
            f"Flash message too long ({len(message)} > {MAX_FLASH_MESSAGE_CHARS} chars); "
            "render long results on a dedicated page instead"
        )
    enc_key, mac_key = _derive_flash_keys(session_secret)
    nonce = secrets.token_bytes(_NONCE_BYTES)
    pt_bytes = json.dumps({"kind": kind, "message": message}, separators=(",", ":")).encode("utf-8")
    stream = _ctr_keystream(enc_key, nonce, len(pt_bytes))
    ct_bytes = bytes(a ^ b for a, b in zip(pt_bytes, stream))

    nonce_b64 = _b64encode(nonce)
    ct_b64 = _b64encode(ct_bytes)
    expiry = str(int(time.time()) + int(ttl_seconds))
    binding_hex = _binding_digest(binding)
    mac_input = MAC_INPUT_SEP.join((_FLASH_VERSION, nonce_b64, ct_b64, expiry, binding_hex)).encode("ascii")
    mac = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
    return FIELD_SEP.join((_FLASH_VERSION, nonce_b64, ct_b64, expiry, _b64encode(mac)))


def verify_flash(
    session_secret: str,
    value: str,
    *,
    binding: str = "",
) -> Optional[Tuple[str, str]]:
    """Return ``(kind, message)`` for a valid, unexpired flash cookie, else None.

    The MAC is checked first (constant-time via ``hmac.compare_digest``), then
    the expiry, then decryption and schema validation. Malformed inputs return None.
    """
    if not session_secret or not value:
        return None
    parts = value.split(FIELD_SEP)
    if len(parts) != 5:
        return None
    version, nonce_b64, ct_b64, expiry_str, mac_b64 = parts
    if version != _FLASH_VERSION:
        return None
    try:
        enc_key, mac_key = _derive_flash_keys(session_secret)
        binding_hex = _binding_digest(binding)
        mac_input = MAC_INPUT_SEP.join((version, nonce_b64, ct_b64, expiry_str, binding_hex)).encode("ascii")
        expected = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
        provided_mac = _b64decode(mac_b64)
    except (ValueError, TypeError, UnicodeEncodeError):
        return None
    if not hmac.compare_digest(expected, provided_mac):
        return None
    try:
        expiry = int(expiry_str)
    except ValueError:
        return None
    if time.time() >= expiry:
        return None
    try:
        nonce = _b64decode(nonce_b64)
        ct_bytes = _b64decode(ct_b64)
        if len(nonce) != _NONCE_BYTES:
            return None
        stream = _ctr_keystream(enc_key, nonce, len(ct_bytes))
        pt_bytes = bytes(a ^ b for a, b in zip(ct_bytes, stream))
        payload = json.loads(pt_bytes.decode("utf-8"))
    except (ValueError, TypeError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    kind = payload.get("kind")
    message = payload.get("message")
    if kind not in FLASH_KINDS or not isinstance(message, str):
        return None
    return kind, message
