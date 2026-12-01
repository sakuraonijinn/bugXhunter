"""Crypto layer: encrypt payload with a pre-shared key.

Stdlib-only: derives a keystream from the PSK + nonce using SHA-256 in
counter mode, then XORs. Not a substitute for audited crypto, but keeps
plaintext secrets off the drop and is unit-testable.

WIRE FORMAT v2 (incompatible with v1): nonce(8) || ciphertext || tag(32).
v1 used a truncated 8-byte HMAC, which is forgeable after a small number
of guessed packets. Both ends must be upgraded together; old blobs are
rejected as too short or as a MAC mismatch.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct


NONCE_LEN = 8
TAG_LEN = 32  # full HMAC-SHA256, not a truncated prefix


def _keystream(psk: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(psk + nonce + struct.pack(">I", counter)).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt(plaintext: bytes, psk: bytes, nonce: bytes = None) -> bytes:
    """Return nonce(8) + ciphertext + full 32-byte HMAC. PSK is required."""
    if not psk:
        raise ValueError("psk must not be empty")
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_LEN)
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce must be 8 bytes")
    ks = _keystream(psk, nonce, len(plaintext))
    ct = bytes(p ^ k for p, k in zip(plaintext, ks))
    # Full HMAC-SHA256 tag; never truncate the integrity check.
    mac = hmac.new(psk, nonce + ct, hashlib.sha256).digest()
    return nonce + ct + mac


def decrypt(blob: bytes, psk: bytes) -> bytes:
    """Inverse of encrypt. Raises ValueError on bad MAC / truncation."""
    if not psk:
        raise ValueError("psk must not be empty")
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise ValueError("ciphertext too short for v2 drop format")
    nonce = blob[:NONCE_LEN]
    mac = blob[-TAG_LEN:]
    ct = blob[NONCE_LEN:-TAG_LEN]
    expected = hmac.new(psk, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise ValueError("MAC mismatch")
    ks = _keystream(psk, nonce, len(ct))
    return bytes(c ^ k for c, k in zip(ct, ks))
