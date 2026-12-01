"""Framing layer: sync, header, payload, CRC, postamble.

All functions are pure and operate on bytes / lists of ints, so they are
straightforward to unit-test without hardware.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

# Sync patterns are expressed in BITS, not fixed millisecond pulses. The C
# receiver samples one bit per WINDOW_SAMPLES window, so preamble/postamble
# must occupy whole symbol windows. 0xA5 x6 = 48 bits (the receiver's preamble
# skip); 0xFF x3 = 24 bits (its postamble marker, accepted by the C decoder).
SYNC_BYTE = 0xA5
POSTAMBLE_BYTE = 0xFF
PREAMBLE_BITS = bytes([SYNC_BYTE]) * 6
POSTAMBLE_BITS = bytes([POSTAMBLE_BYTE]) * 3


def _bits_to_pulses(data: bytes, symbol_ms: float) -> list[float]:
    """One pulse per bit: symbol_ms for 1, silence for 0."""
    out: list[float] = []
    for b in data:
        for i in range(7, -1, -1):
            out.append(symbol_ms if (b >> i) & 1 else 0.0)
    return out


# Exported for callers/tests that want the default-symbol pulse shapes.
DEFAULT_SYMBOL_MS = 2.0
PREAMBLE = _bits_to_pulses(PREAMBLE_BITS, DEFAULT_SYMBOL_MS)
POSTAMBLE = _bits_to_pulses(POSTAMBLE_BITS, DEFAULT_SYMBOL_MS)

VERSION = 1
# A frame payload carries the v2 crypto blob: nonce(8) + ciphertext + tag(32).
# It must fit 64 bytes, so the plaintext itself is at most 24 bytes.
MAX_PAYLOAD_BYTES = 64


def crc8(data: bytes, poly: int = 0x07, init: int = 0x00) -> int:
    crc = init
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 0x80:
                crc = ((crc << 1) ^ poly) & 0xFF
            else:
                crc = (crc << 1) & 0xFF
    return crc


def crc16(data: bytes, poly: int = 0x8005, init: int = 0x0000) -> int:
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ poly) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


@dataclass
class Frame:
    version: int
    drop_id: Optional[int]  # None means "no tag"
    payload: bytes
    crc: int = 0
    # The C receiver checks a CRC16. Keep the default aligned with the
    # production format so a caller cannot silently emit an 8-bit CRC that
    # no receiver will accept.
    crc_bits: int = 16

    def __post_init__(self):
        if self.version < 0 or self.version > 255:
            raise ValueError("version must fit in one byte")
        if self.drop_id is not None and not (0 <= self.drop_id <= 0xFFFF):
            raise ValueError("drop_id must fit in two bytes or be None")
        if len(self.payload) > MAX_PAYLOAD_BYTES:
            raise ValueError("payload too large")
        if self.crc_bits not in (8, 16):
            raise ValueError("crc_bits must be 8 or 16")


def _header_bytes(frame: Frame) -> bytes:
    drop_id = 0 if frame.drop_id is None else frame.drop_id
    tag_flag = 0 if frame.drop_id is None else 1
    return struct.pack(">BBH", frame.version, tag_flag, drop_id) + struct.pack(">B", len(frame.payload))


def encode_frame(frame: Frame) -> bytes:
    """Encode a frame into a byte stream: header + payload + CRC."""
    header = _header_bytes(frame)
    crc_input = header + frame.payload
    if frame.crc_bits == 16:
        crc = crc16(crc_input)
        crc_bytes = struct.pack(">H", crc)
    else:
        crc = crc8(crc_input)
        crc_bytes = struct.pack(">B", crc)
    frame.crc = crc
    return header + frame.payload + crc_bytes


def decode_frame(data: bytes, crc_bits: int = 16) -> Frame:
    """Decode a frame from a byte stream. Raises ValueError on bad CRC / truncation."""
    if len(data) < 5:
        raise ValueError("frame too short")
    version, tag_flag, drop_id = struct.unpack(">BBH", data[:4])
    # Fail closed on formats this receiver does not understand, matching
    # the checks in audio_receiver.c:decode_frame().
    if version != 1:
        raise ValueError(f"unsupported frame version: {version}")
    if tag_flag > 1:
        raise ValueError("invalid tag flag")
    if tag_flag == 0 and drop_id != 0:
        raise ValueError("untagged frame must have drop_id 0")
    (plen,) = struct.unpack(">B", data[4:5])
    if plen > MAX_PAYLOAD_BYTES:
        raise ValueError("declared payload length exceeds the frame limit")
    if len(data) < 5 + plen + (2 if crc_bits == 16 else 1):
        raise ValueError("truncated frame")
    payload = data[5:5 + plen]
    off = 5 + plen
    if crc_bits == 16:
        (crc,) = struct.unpack(">H", data[off:off + 2])
        off += 2
    else:
        (crc,) = struct.unpack(">B", data[off:off + 1])
        off += 1
    crc_input = data[:5 + plen]
    expected = crc16(crc_input) if crc_bits == 16 else crc8(crc_input)
    if expected != crc:
        raise ValueError(f"CRC mismatch: got {crc}, expected {expected}")
    did = drop_id if tag_flag else None
    return Frame(version=version, drop_id=did, payload=payload, crc=crc, crc_bits=crc_bits)


def frame_to_pulses(frame_bytes: bytes, symbol_ms: float = DEFAULT_SYMBOL_MS) -> list[float]:
    """Convert a frame into OOK pulse durations, one pulse per bit.

    Preamble and postamble are bit patterns, so they use the same symbol
    duration as the frame body. This is what makes the stream decodable by
    the C receiver's one-bit-per-window demodulator.
    """
    return _bits_to_pulses(PREAMBLE_BITS + frame_bytes + POSTAMBLE_BITS, symbol_ms)


def pulses_to_bytes(pulses: list[float], symbol_ms: float = DEFAULT_SYMBOL_MS,
                    threshold: float = 0.5) -> bytes:
    """Demodulate OOK pulse durations back into bytes (best-effort)."""
    # Strip 48 preamble bits and 24 postamble bits (same counts as the C
    # receiver), then decode one bit per remaining pulse.
    body = pulses[len(PREAMBLE_BITS) * 8:]
    tail = len(POSTAMBLE_BITS) * 8
    if len(body) >= tail:
        body = body[:-tail]
    out = bytearray()
    i = 0
    while i + 8 <= len(body):
        byte = 0
        for j in range(8):
            if body[i + j] >= symbol_ms * threshold:
                byte = (byte << 1) | 1
            else:
                byte = byte << 1
        out.append(byte)
        i += 8
    return bytes(out)
