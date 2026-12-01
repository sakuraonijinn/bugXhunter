// Known-answer tests for the hand-written crypto in audio_receiver.c.
// Build/run from the repo root:
//   gcc -std=c11 -Wall -Wextra -I c/receiver
//       -o /tmp/test_receiver_crypto tests/test_receiver_crypto.c -lm
//   /tmp/test_receiver_crypto
//
// The receiver is built with only -lm on the target, so it cannot link
// OpenSSL. These vectors keep its SHA-256/HMAC in lockstep with Python's.

#define main bugxhunter_receiver_main
#include "audio_receiver.c"
#undef main

#include <stddef.h>

static int from_hex(const char *hex, unsigned char *out, size_t cap) {
    size_t n = 0;
    while (hex[0] && hex[1]) {
        char pair[3] = {hex[0], hex[1], 0};
        if (n >= cap) return -1;
        out[n++] = (unsigned char)strtoul(pair, NULL, 16);
        hex += 2;
    }
    return (int)n;
}

static int matches(const unsigned char *got, const char *expected_hex, size_t len) {
    unsigned char expected[64];
    if (from_hex(expected_hex, expected, sizeof(expected)) != (int)len) return 0;
    return memcmp(got, expected, len) == 0;
}

int main(void) {
    int failed = 0;
    unsigned char digest[32];

    SHA256((const unsigned char *)"abc", 3, digest);
    if (!matches(digest,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32)) {
        fprintf(stderr, "FAIL SHA256(abc)\n"); failed++;
    }

    unsigned char long_input[200];
    for (size_t i = 0; i < sizeof(long_input); i++) long_input[i] = (unsigned char)i;
    SHA256(long_input, sizeof(long_input), digest);
    if (!matches(digest,
        "1901da1c9f699b48f6b2636e65cbf73abf99d0441ef67f5c540a42f7051dec6f", 32)) {
        fprintf(stderr, "FAIL SHA256(bytes(range(200)))\n"); failed++;
    }

    unsigned char psk[32], data[12], mac[32];
    for (size_t i = 0; i < sizeof(psk); i++) psk[i] = (unsigned char)i;
    memcpy(data, "known answer", 12);
    if (hmac_sha256(psk, sizeof(psk), data, sizeof(data), mac) != 0 ||
        !matches(mac,
            "161440b0922ff5e8a50aa1f4ca1427eae8e73fc065c6b1e938f93c0c64459dc8", 32)) {
        fprintf(stderr, "FAIL HMAC-SHA256 known answer\n"); failed++;
    }

    // Blob emitted by Python encrypt(b"abc", bytes(range(32))) with the
    // nonce fixed to bytes(range(8)) for reproducibility.
    unsigned char blob[43];
    int blob_len = from_hex(
        "0001020304050607dc9696a8bfd044c8e9b59163f61689f9744f3e1406f56c0f"
        "8625e49c376cc3c23b64c4", blob, sizeof(blob));
    unsigned char plain[64];
    int plain_len = decrypt_payload(blob, blob_len, psk, sizeof(psk),
                                    plain, sizeof(plain));
    if (plain_len != 3 || memcmp(plain, "abc", 3) != 0) {
        fprintf(stderr, "FAIL decrypt_payload (got %d)\n", plain_len); failed++;
    }
    blob[blob_len - 1] ^= 1;
    if (decrypt_payload(blob, blob_len, psk, sizeof(psk),
                        plain, sizeof(plain)) != -2) {
        fprintf(stderr, "FAIL tampered tag was accepted\n"); failed++;
    }

    if (failed == 0) printf("receiver crypto: 5 known-answer checks passed\n");
    return failed ? 1 : 0;
}
