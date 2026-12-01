"""CLI + frame emitter: transmit an ELF over ultrasonic FSK audio."""

import argparse
import hashlib
import os
import struct
import subprocess
import time

from bugxhunter.drop.audio_driver import AudioCoilDriver
from bugxhunter.drop.crypto import NONCE_LEN, TAG_LEN, encrypt
from bugxhunter.drop.framing import Frame, encode_frame, frame_to_pulses, MAX_PAYLOAD_BYTES

# v2 crypto blob is nonce(8) + ciphertext + tag(32), and that blob must fit
# inside a frame payload. Only 24 ELF bytes can go in one drop frame.
ELF_CHUNK_BYTES = MAX_PAYLOAD_BYTES - NONCE_LEN - TAG_LEN

# The two IDs above the chunk range carry a final manifest: total length and
# the first half of the SHA-256, then the second half. The receiver publishes
# nothing until the whole assembled file hashes to that value.
MANIFEST_LEN_ID = 0xFFFE
MANIFEST_HASH_ID = 0xFFFF


def transmit_elf(elf_path: str, psk: bytes, mark_freq: int = 18500,
                 space_freq: int = 19500, symbol_ms: float = 10.0) -> None:
    with open(elf_path, "rb") as f:
        data = f.read()

    driver = AudioCoilDriver(mark_freq=mark_freq, space_freq=space_freq)

    def emit(plaintext: bytes, drop_id: int) -> None:
        # Encrypt first, then frame the *blob* — that is exactly what the
        # receiver decodes: decode_frame -> payload -> decrypt.
        blob = encrypt(plaintext, psk)
        frame = Frame(version=1, drop_id=drop_id, payload=blob, crc_bits=16)
        pulses = frame_to_pulses(encode_frame(frame), symbol_ms=symbol_ms)
        for p in pulses:
            if p > 0:
                driver.pulse(p, bit=1)
            else:
                driver.idle()
                time.sleep(symbol_ms / 1000.0)
        # magnetic sync pulse between frames
        subprocess.run(["termux-vibrator", "vibrate", "-t", "10"],
                       check=False, capture_output=True)

    seq = 0
    offset = 0
    while offset < len(data):
        emit(data[offset:offset + ELF_CHUNK_BYTES], seq)
        seq += 1
        offset += ELF_CHUNK_BYTES

    if seq > MANIFEST_LEN_ID:
        raise ValueError("too many chunks for the 16-bit drop id space")

    digest = hashlib.sha256(data).digest()
    # 20 and 16 bytes of plaintext fit the 24-byte v2 chunk limit.
    emit(struct.pack(">I", len(data)) + digest[:16], MANIFEST_LEN_ID)
    emit(digest[16:], MANIFEST_HASH_ID)

    driver.idle()


def main():
    parser = argparse.ArgumentParser(description="Transmit ELF over audio drop")
    parser.add_argument("--elf", required=True)
    parser.add_argument("--psk", help="hex-encoded PSK (prefer --psk-file: argv is visible to other users)")
    parser.add_argument("--psk-file", help="path to a 0600 file holding the hex PSK")
    parser.add_argument("--mark", type=int, default=18500)
    parser.add_argument("--space", type=int, default=19500)
    parser.add_argument("--symbol-ms", type=float, default=10.0)
    args = parser.parse_args()

    if bool(args.psk) == bool(args.psk_file):
        parser.error("supply exactly one of --psk or --psk-file")
    if args.psk_file:
        with open(args.psk_file, "r", encoding="utf-8") as handle:
            psk_hex = handle.read().strip()
    else:
        psk_hex = args.psk
    psk = bytes.fromhex(psk_hex)
    transmit_elf(args.elf, psk, mark_freq=args.mark,
                 space_freq=args.space, symbol_ms=args.symbol_ms)


if __name__ == "__main__":
    main()
