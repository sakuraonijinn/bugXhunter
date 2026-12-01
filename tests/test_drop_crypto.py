import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bugxhunter.drop.crypto import encrypt, decrypt


def test_roundtrip():
    psk = b"shared-secret-key"
    pt = b"top secret payload"
    blob = encrypt(pt, psk)
    assert decrypt(blob, psk) == pt


def test_wrong_key_fails():
    blob = encrypt(b"hi", b"key1")
    try:
        decrypt(blob, b"key2")
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_tamper_fails():
    blob = bytearray(encrypt(b"hi", b"key"))
    blob[-1] ^= 0xFF
    try:
        decrypt(bytes(blob), b"key")
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_nonce_randomness():
    a = encrypt(b"hi", b"key")
    b = encrypt(b"hi", b"key")
    assert a != b  # random nonce
    assert decrypt(a, b"key") == b"hi"


if __name__ == "__main__":
    # The setup scripts invoke these files directly. Run every test_* here
    # so "Running tests..." is a real check rather than a silent exit 0.
    import sys as _sys
    _failed = 0
    for _name, _fn in sorted(list(globals().items())):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print("ok   " + _name)
            except Exception as _exc:
                _failed += 1
                print("FAIL {}: {}".format(_name, _exc))
    print("{} test(s), {} failed".format(
        len([n for n in globals() if n.startswith("test_")]), _failed))
    _sys.exit(1 if _failed else 0)
