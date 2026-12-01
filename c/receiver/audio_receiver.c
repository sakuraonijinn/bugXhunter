// File: c/receiver/audio_receiver.c
// Audio receiver for FSK drop chain - Phone C (no Termux, no Python)
// Real-time demodulation loop with Goertzel detection

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <math.h>
#include <stdarg.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdint.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define SAMPLE_RATE 44100.0
#define WINDOW_SAMPLES 441 // 10ms at 44.1kHz
#define MARK_FREQ 18500.0
#define SPACE_FREQ 19500.0
#define PREAMBLE_LEN 6
#define POSTAMBLE_LEN 3
// framing.py emits 0xA5 x6 as the 48-bit sync word and 0xFF x3 as the
// postamble; verify the sync instead of blindly skipping 48 bits.
#define PREAMBLE_BYTE 0xA5
#define POSTAMBLE_BYTE 0xFF
#define MAX_PAYLOAD_BYTES 64
#define NONCE_LEN 8
// Wire format v2: nonce(8) || ciphertext || HMAC-SHA256(32). The old
// 8-byte tag was truncated and is no longer accepted on either side.
#define HMAC_LEN 32
// Multi-frame transfers reserve two IDs above the 16-bit chunk range for a
// final manifest: length + first half of the SHA-256, then the second half.
// The file is only published after the whole-file hash verifies.
#define MANIFEST_LEN_ID 0xFFFE
#define MANIFEST_HASH_ID 0xFFFF
#define CHUNK_BYTES (MAX_PAYLOAD_BYTES - NONCE_LEN - HMAC_LEN)
#define TMP_PATH "/data/local/tmp/xbug-drop-payload.bin.part"
#define MAX_PSK_BYTES 64  // long enough for a real secret; bounded for stack buffers
#define BYTE_BUFFER_LEN 128
#define FRAME_BUFFER_LEN 128
// Received data is stored, never executed. Not an executable path.
#define OUT_PATH "/data/local/tmp/xbug-drop-payload.bin"
#define MAX_BITS 2048

// Load the PSK from a file named by the environment. There is no
// compiled-in default: a fixed key is a public key.
static int load_psk(unsigned char *out, size_t cap, size_t *out_len) {
    const char *path = getenv("BUGXHUNTER_DROP_PSK_FILE");
    if (!path || !*path) path = getenv("DROP_PSK_FILE");
    if (!path || !*path) {
        fprintf(stderr, "set BUGXHUNTER_DROP_PSK_FILE to a secret file\n");
        return -1;
    }
    char resolved[1024];
    const char *home = getenv("HOME");
    if (strncmp(path, "~/", 2) == 0) {
        snprintf(resolved, sizeof(resolved), "%s/%s", home ? home : ".", path + 2);
    } else {
        snprintf(resolved, sizeof(resolved), "%s", path);
    }
    int fd = open(resolved, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        perror("open PSK file");
        return -1;
    }
    // Read one byte beyond the maximum so a file of exactly cap bytes is
    // accepted but a longer one is still rejected unambiguously.
    unsigned char probe[MAX_PSK_BYTES + 1];
    ssize_t n = read(fd, probe, sizeof(probe));
    close(fd);
    if (n <= 0) {
        fprintf(stderr, "PSK file is empty\n");
        return -1;
    }
    if ((size_t)n > cap) {
        fprintf(stderr, "PSK file is too long\n");
        return -1;
    }
    memcpy(out, probe, (size_t)n);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) n--;
    if (n < 16) {
        fprintf(stderr, "PSK is too short (need at least 16 bytes)\n");
        return -1;
    }
    *out_len = (size_t)n;
    return 0;
}

// The emitter (bugxhunter/drop/framing.py) uses 3/1 ms preamble pulses and
// 1 ms postamble pulses. The receiver works in WINDOW_SAMPLES-sized symbol
// windows, so only the byte-level postamble pattern is checked below.

// Goertzel detector
typedef struct {
    double coeff;
    double s0;
    double s1;
    double s2;
} Goertzel;

static void goertzel_init(Goertzel *g, double freq, int N, int sample_rate) {
    // N is the caller's window size; the Goertzel recurrence only needs the
    // frequency coefficient, so keep the parameter explicit but unused.
    (void)N;
    double w = 2.0 * M_PI * freq / sample_rate;
    g->coeff = 2.0 * cos(w);
    g->s0 = g->s1 = g->s2 = 0.0;
}

static void goertzel_feed(Goertzel *g, double sample) {
    double temp = sample + g->coeff * g->s1 - g->s2;
    g->s2 = g->s1;
    g->s1 = g->s0;
    g->s0 = temp;
}

static double goertzel_mag(const Goertzel *g) {
    return sqrt(g->s1 * g->s1 + g->s2 * g->s2 - g->coeff * g->s1 * g->s2);
}

// CRC16 implementation matching Python
static unsigned short crc16_table[256];

static void init_crc16_table() {
    for (int i = 0; i < 256; i++) {
        unsigned short crc = (unsigned short)i;
        for (int j = 0; j < 8; j++) {
            if (crc & 0x8000) {
                crc = ((crc << 1) ^ 0x8005) & 0xFFFF;
            } else {
                crc = (crc << 1) & 0xFFFF;
            }
        }
        crc16_table[i] = crc;
    }
}

static unsigned short compute_crc16(const unsigned char *data, int len) {
    unsigned short crc = 0x0000;
    for (int i = 0; i < len; i++) {
        crc ^= (unsigned short)data[i] << 8;
        for (int j = 0; j < 8; j++) {
            if (crc & 0x8000) {
                crc = ((crc << 1) ^ 0x8005) & 0xFFFF;
            } else {
                crc = (crc << 1) & 0xFFFF;
            }
        }
    }
    return crc;
}

// --- Minimal SHA-256 implementation (RFC 6234) ---
typedef struct { unsigned int state[8]; unsigned int count[2]; unsigned char buffer[64]; } SHA256_CTX;

static const unsigned int sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_transform(SHA256_CTX *ctx, const unsigned char *data) {
    unsigned int a,b,c,d,e,f,g,h,t1,t2,m[64];
    int i,j;
    for (i=0,j=0; i<16; i++,j+=4)
        m[i] = ((unsigned int)data[j]<<24)|((unsigned int)data[j+1]<<16)|((unsigned int)data[j+2]<<8)|((unsigned int)data[j+3]);
    for (; i<64; i++)
        // w[i] = σ1(w[i-2]) + w[i-7] + σ0(w[i-15]) + w[i-16]. The w[i-16]
        // term was missing, which made every digest (and therefore every
        // HMAC and keystream block) wrong.
        m[i] = ( ((m[i-2]>>17)|(m[i-2]<<15)) ^ ((m[i-2]>>19)|(m[i-2]<<13)) ^ (m[i-2]>>10) ) +
               m[i-7] + ( ((m[i-15]>>7)|(m[i-15]<<25)) ^ ((m[i-15]>>18)|(m[i-15]<<14)) ^ (m[i-15]>>3) ) +
               m[i-16];
    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];
    for (i=0; i<64; i++) {
        t1 = h + ( ((e>>6)|(e<<26)) ^ ((e>>11)|(e<<21)) ^ ((e>>25)|(e<<7)) ) + ((e&f)^((~e)&g)) + sha256_k[i] + m[i];
        t2 = ( ((a>>2)|(a<<30)) ^ ((a>>13)|(a<<19)) ^ ((a>>22)|(a<<10)) ) + ((a&b)^(a&c)^(b&c));
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

static void SHA256_Init(SHA256_CTX *ctx) {
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85; ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c; ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
    ctx->count[0]=ctx->count[1]=0;
}

static void SHA256_Update(SHA256_CTX *ctx, const unsigned char *data, size_t len) {
    // count[0] holds the LOW 32 bits of the total bit count. The number of
    // bytes already sitting in buffer is (count[0]/8) mod 64: 2^32 bits is
    // exactly 2^29 bytes, a multiple of 64, so masking stays correct after
    // count[0] wraps. Using the unmasked bit count here makes j >= 64 for
    // any long input and turns the memcpy below into a buffer overflow.
    size_t i, j = (size_t)((ctx->count[0] >> 3) & 63u);
    unsigned int bits = (unsigned int)(len << 3);
    unsigned int carry = (unsigned int)(len >> 29);
    ctx->count[1] += (ctx->count[0] + bits) < ctx->count[0] ? 1u : 0u;
    ctx->count[0] += bits;
    ctx->count[1] += carry;
    if ((j + len) > 63) {
        memcpy(ctx->buffer + j, data, 64 - j);
        sha256_transform(ctx, ctx->buffer);
        for (i = 64 - j; i + 63 < len; i += 64)
            sha256_transform(ctx, data + i);
        j = 0;
    } else i = 0;
    memcpy(ctx->buffer + j, data + i, len - i);
}

static void SHA256_Final(unsigned char *md, SHA256_CTX *ctx) {
    unsigned char finalcount[8];
    int i;
    for (i = 0; i < 8; i++)
        finalcount[i] = (unsigned char)((ctx->count[(i>=4)?0:1] >> ((3-(i&3))*8)) & 0xff);
    // Pad with ONE 0x80 byte followed by zero bytes. Re-appending 0x80 in
    // the loop is a different message and produces the wrong digest.
    unsigned char pad = 0x80;
    SHA256_Update(ctx, &pad, 1);
    pad = 0x00;
    while ((ctx->count[0] & 504u) != 448u)
        SHA256_Update(ctx, &pad, 1);
    SHA256_Update(ctx, finalcount, 8);
    for (i = 0; i < 8; i++) {
        md[i*4]   = (unsigned char)((ctx->state[i] >> 24) & 0xff);
        md[i*4+1] = (unsigned char)((ctx->state[i] >> 16) & 0xff);
        md[i*4+2] = (unsigned char)((ctx->state[i] >> 8) & 0xff);
        md[i*4+3] = (unsigned char)(ctx->state[i] & 0xff);
    }
}

static void SHA256(const unsigned char *data, size_t len, unsigned char *md) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, data, len);
    SHA256_Final(md, &ctx);
}

// Full 32-byte HMAC-SHA256. Returns -1 when the inputs cannot fit the
// fixed-size working buffers; the caller must fail closed in that case.
static int hmac_sha256(const unsigned char *key, size_t keylen,
                       const unsigned char *data, size_t datalen,
                       unsigned char *out) {
    if (keylen == 0 || datalen > MAX_PAYLOAD_BYTES + NONCE_LEN) return -1;
    unsigned char k[64];
    memset(k, 0, 64);
    if (keylen > 64) {
        SHA256(key, keylen, k);
    } else {
        memcpy(k, key, keylen);
    }
    unsigned char ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    unsigned char inner[64 + MAX_PAYLOAD_BYTES + NONCE_LEN];
    memcpy(inner, ipad, 64);
    memcpy(inner + 64, data, datalen);
    unsigned char inner_hash[32];
    SHA256(inner, 64 + datalen, inner_hash);
    unsigned char outer[64 + 32];
    memcpy(outer, opad, 64);
    memcpy(outer + 64, inner_hash, 32);
    SHA256(outer, 96, out);
    return 0;
}

// Keystream generation (matches Python _keystream). Returns -1 if the
// concatenation would overflow the bounded scratch buffer.
static int keystream_block(const unsigned char *psk, size_t psklen,
                           const unsigned char *nonce, size_t noncelen,
                           unsigned int counter, unsigned char *out) {
    unsigned char buf[256];
    size_t off = 0;
    if (psklen > sizeof(buf) - noncelen - 4) return -1;
    memcpy(buf + off, psk, psklen); off += psklen;
    memcpy(buf + off, nonce, noncelen); off += noncelen;
    buf[off++] = (counter >> 24) & 0xFF;
    buf[off++] = (counter >> 16) & 0xFF;
    buf[off++] = (counter >> 8) & 0xFF;
    buf[off++] = counter & 0xFF;
    SHA256(buf, off, out);
    return 0;
}

// Decrypt payload (nonce(8) + ct + HMAC-SHA256(32)); returns plaintext length,
// -2 on MAC mismatch, -1 on any bounds error.
static int decrypt_payload(const unsigned char *blob, int blob_len,
                          const unsigned char *psk, size_t psklen,
                          unsigned char *out, size_t out_cap) {
    if (blob_len < NONCE_LEN + HMAC_LEN) return -1;
    int ct_len = blob_len - NONCE_LEN - HMAC_LEN;
    if (ct_len < 0 || ct_len > MAX_PAYLOAD_BYTES) return -1;
    if (out_cap < (size_t)ct_len) return -1;

    unsigned char nonce[NONCE_LEN];
    memcpy(nonce, blob, NONCE_LEN);
    const unsigned char *mac_in = blob + blob_len - HMAC_LEN;
    const unsigned char *ct = blob + NONCE_LEN;

    // The HMAC input is nonce + ciphertext. Both copies are bounded by
    // the constants checked above, so no frame can overrun hmac_input.
    unsigned char hmac_input[NONCE_LEN + MAX_PAYLOAD_BYTES];
    memcpy(hmac_input, nonce, NONCE_LEN);
    memcpy(hmac_input + NONCE_LEN, ct, (size_t)ct_len);
    unsigned char expected_mac[HMAC_LEN];
    if (hmac_sha256(psk, psklen, hmac_input,
                    (size_t)ct_len + NONCE_LEN, expected_mac) != 0) {
        return -1;
    }

    // Constant-time comparison over the full 32-byte tag.
    int cmp = 0;
    for (int i = 0; i < HMAC_LEN; i++) {
        cmp |= (mac_in[i] ^ expected_mac[i]);
    }
    if (cmp != 0) {
        return -2; // MAC mismatch
    }
    
    // Decrypt
    unsigned int counter = 0;
    size_t produced = 0;
    while (produced < (size_t)ct_len) {
        unsigned char block[32];
        if (keystream_block(psk, psklen, nonce, NONCE_LEN, counter, block) != 0) {
            return -1;
        }

        int block_size = ct_len - (int)produced;
        if (block_size > 32) block_size = 32;

        for (int i = 0; i < block_size; i++) {
            out[produced + i] = ct[produced + i] ^ block[i];
        }
        produced += block_size;
        counter++;
    }

    return ct_len;
}

// Frame decoder (5-byte header)
static int decode_frame(const unsigned char *frame_bytes, int frame_len,
                       unsigned char *out_payload, size_t out_cap, int *out_len,
                       int *out_drop_id) {
    if (frame_len < 5 || frame_len > FRAME_BUFFER_LEN) {
        return -1;
    }
    
    unsigned char version = frame_bytes[0];
    unsigned char tag_flag = frame_bytes[1];
    unsigned short drop_id = (unsigned short)((frame_bytes[2] << 8) | frame_bytes[3]);
    unsigned char payload_len = frame_bytes[4];

    // Match bugxhunter.drop.framing: only frame version 1 is understood, and
    // tag_flag=0 means drop_id must be 0 (an untagged frame). Fail closed on
    // anything else instead of mis-decoding a newer or malformed frame.
    if (version != 1) return -1;
    if (tag_flag > 1) return -1;
    if (tag_flag == 0 && drop_id != 0) return -1;

    // A one-byte length field must still fit both our payload buffer and
    // the caller's output buffer; never copy from an unchecked header.
    if (payload_len > MAX_PAYLOAD_BYTES || payload_len > out_cap) {
        return -1;
    }
    if (frame_len < 5 + (int)payload_len + 2) {
        return -1;
    }
    
    // Check CRC16
    unsigned short stored_crc = (frame_bytes[5 + payload_len] << 8) | frame_bytes[6 + payload_len];
    unsigned short computed_crc = compute_crc16(frame_bytes, 5 + payload_len);
    
    if (stored_crc != computed_crc) {
        return -2;
    }
    
    memcpy(out_payload, &frame_bytes[5], payload_len);
    *out_len = payload_len;
    *out_drop_id = tag_flag ? (int)drop_id : -1;
    return 0;
}

// Demodulation state machine
typedef enum {
    STATE_SEARCH_PREAMBLE,
    STATE_READ_BITS,
    STATE_DECODE_FRAME
} DemodState;

// Bit extraction from Goertzel magnitudes
static int extract_bit(double mark_mag, double space_mag) {
    return mark_mag > space_mag ? 1 : 0;
}

// Bit extraction and framing are handled by process_sample_buffer() below,
// which feeds the state machine one symbol at a time. The older whole-buffer
// decode path was removed: it ignored preamble/postamble boundaries and could
// accept a frame starting at an arbitrary bit offset.

// Store authenticated chunks at their sequence-derived offset, never by
// blind append. A duplicate, dropped or reordered frame can no longer
// silently corrupt the file. The data is stored for inspection only; the
// old execve("/data/local/tmp/xbug-boot", ...) path is gone for good.
static int store_chunk(unsigned int seq, const unsigned char *payload, int len) {
    if (len < 0 || len > CHUNK_BYTES || seq > 0xFFFDu) return -1;
    int fd = open(TMP_PATH, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    off_t offset = (off_t)seq * (off_t)CHUNK_BYTES;
    size_t off = 0;
    int rc = 0;
    while (off < (size_t)len) {
        ssize_t written = pwrite(fd, payload + off, (size_t)len - off,
                                 offset + (off_t)off);
        if (written <= 0) { rc = -1; break; }
        off += (size_t)written;
    }
    if (close(fd) != 0) rc = -1;
    return rc;
}

// Publish the assembled file only if its whole-file SHA-256 matches the
// manifest sent after the data frames.
static int publish_if_valid(size_t expected_len,
                            const unsigned char *expected_hash) {
    int fd = open(TMP_PATH, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;
    unsigned char buf[4096];
    unsigned char digest[32];
    // A compact local SHA-256 over the streamed file; the transfer limit is
    // bounded by the manifest's 32-bit length, which we cap for safety.
    if (expected_len > 64u * 1024u * 1024u) { close(fd); return -1; }
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    size_t total = 0;
    ssize_t n;
    while (total < expected_len && (n = read(fd, buf, sizeof(buf))) > 0) {
        size_t take = (size_t)n;
        if (take > expected_len - total) take = expected_len - total;
        SHA256_Update(&ctx, buf, take);
        total += take;
    }
    // Reject trailing bytes: the manifest hash covers exactly expected_len.
    unsigned char extra;
    ssize_t more = read(fd, &extra, 1);
    close(fd);
    if (total != expected_len || more != 0) { unlink(TMP_PATH); return -1; }
    // SHA-256_Final needs the exact bit count, so hash a synthetic context
    // with the length we actually streamed.
    ctx.count[0] = (unsigned int)((expected_len << 3) & 0xffffffffu);
    ctx.count[1] = (unsigned int)(expected_len >> 29);
    SHA256_Final(digest, &ctx);
    if (memcmp(digest, expected_hash, 32) != 0) {
        unlink(TMP_PATH);
        fprintf(stderr, "drop manifest hash mismatch; nothing published\n");
        return -1;
    }
    // rename() replaces any regular file at OUT_PATH without following it.
    if (rename(TMP_PATH, OUT_PATH) != 0) { unlink(TMP_PATH); return -1; }
    printf("drop published: %zu bytes (hash verified)\n", expected_len);
    return 0;
}

// Demodulation state machine context
typedef struct {
    DemodState state;
    int bit_buffer[MAX_BITS];
    int bit_count;
    unsigned char byte_buffer[BYTE_BUFFER_LEN];
    int byte_count;
    int preamble_match;
    int postamble_match;
    int frame_ready;
    unsigned char frame_data[256];
    int frame_len;
    // Transfer-level state must survive an individual frame reset.
    unsigned int expected_seq;
    unsigned int manifest_len;
    unsigned char manifest_hash[32];
    int manifest_len_seen;
    int manifest_hash_seen;
} DemodContext;

static void demod_reset_frame(DemodContext *ctx) {
    // Clear only the current symbol/frame buffers. Sequence and manifest
    // state belong to the whole transfer and must not be lost here.
    ctx->state = STATE_SEARCH_PREAMBLE;
    ctx->bit_count = 0;
    ctx->byte_count = 0;
    ctx->preamble_match = 0;
    ctx->postamble_match = 0;
    ctx->frame_ready = 0;
    ctx->frame_len = 0;
    memset(ctx->bit_buffer, 0, sizeof(ctx->bit_buffer));
    memset(ctx->byte_buffer, 0, sizeof(ctx->byte_buffer));
    memset(ctx->frame_data, 0, sizeof(ctx->frame_data));
}

static void demod_init(DemodContext *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->state = STATE_SEARCH_PREAMBLE;
    ctx->expected_seq = 0;
    ctx->manifest_len_seen = 0;
    ctx->manifest_hash_seen = 0;
    unlink(TMP_PATH);
}

// Process a single bit through the state machine
static void demod_feed_bit(DemodContext *ctx, int bit) {
    switch (ctx->state) {
        case STATE_SEARCH_PREAMBLE:
            if (ctx->bit_count < MAX_BITS) {
                ctx->bit_buffer[ctx->bit_count++] = bit;
            }
            if (ctx->bit_count >= PREAMBLE_LEN * 8) {
                int sync_ok = 1;
                for (int i = 0; i < PREAMBLE_LEN * 8; i++) {
                    int expected = (PREAMBLE_BYTE >> (7 - (i % 8))) & 1;
                    if (ctx->bit_buffer[i] != expected) {
                        sync_ok = 0;
                        break;
                    }
                }
                if (sync_ok) {
                    ctx->state = STATE_READ_BITS;
                    ctx->bit_count = 0;
                } else {
                    // Slide one bit and keep hunting for the real sync word.
                    for (int i = 0; i < ctx->bit_count - 1; i++) {
                        ctx->bit_buffer[i] = ctx->bit_buffer[i + 1];
                    }
                    ctx->bit_count--;
                }
            }
            break;
            
        case STATE_READ_BITS:
            if (ctx->bit_count < MAX_BITS) {
                ctx->bit_buffer[ctx->bit_count++] = bit;
            }
            if (ctx->bit_count >= POSTAMBLE_LEN * 8) {
                int postamble_found = 1;
                for (int i = 0; i < POSTAMBLE_LEN; i++) {
                    int idx = ctx->bit_count - (POSTAMBLE_LEN - i) * 8;
                    unsigned char byte = 0;
                    for (int j = 0; j < 8; j++) {
                        byte = (byte << 1) | ctx->bit_buffer[idx + j];
                    }
                    // framing.py emits 1 ms postamble pulses, which demodulate
                    // to logic 1 (0xFF bytes); also accept 0x00 for emitters
                    // that use silence as the postamble.
                    if (byte != POSTAMBLE_BYTE && byte != 0x00) {
                        postamble_found = 0;
                        break;
                    }
                }
                if (postamble_found) {
                    ctx->state = STATE_DECODE_FRAME;
                    ctx->byte_count = ctx->bit_count / 8;
                    // Clamp before the byte_buffer write: up to MAX_BITS
                    // of bits can otherwise produce 256 bytes.
                    if (ctx->byte_count > BYTE_BUFFER_LEN) {
                        ctx->byte_count = BYTE_BUFFER_LEN;
                    }
                    for (int i = 0; i < ctx->byte_count; i++) {
                        unsigned char byte = 0;
                        for (int j = 0; j < 8; j++) {
                            byte = (byte << 1) | ctx->bit_buffer[i * 8 + j];
                        }
                        ctx->byte_buffer[i] = byte;
                    }
                    ctx->frame_ready = 1;
                }
            }
            break;
            
        case STATE_DECODE_FRAME:
            break;
    }
}

// Process a buffer of samples through the demodulation pipeline
static int process_sample_buffer(const int16_t *samples, int num_samples,
                                DemodContext *ctx,
                                const unsigned char *psk, size_t psklen) {
    int windows = num_samples / WINDOW_SAMPLES;
    int bits_extracted = 0;
    
    for (int w = 0; w < windows; w++) {
        double mark_mag, space_mag;
        Goertzel mark_g, space_g;
        goertzel_init(&mark_g, MARK_FREQ, WINDOW_SAMPLES, SAMPLE_RATE);
        goertzel_init(&space_g, SPACE_FREQ, WINDOW_SAMPLES, SAMPLE_RATE);
        
        for (int i = 0; i < WINDOW_SAMPLES; i++) {
            goertzel_feed(&mark_g, samples[w * WINDOW_SAMPLES + i]);
            goertzel_feed(&space_g, samples[w * WINDOW_SAMPLES + i]);
        }
        
        mark_mag = goertzel_mag(&mark_g);
        space_mag = goertzel_mag(&space_g);
        
        int bit = extract_bit(mark_mag, space_mag);
        demod_feed_bit(ctx, bit);
        bits_extracted++;
        
        if (ctx->frame_ready) {
            unsigned char payload[MAX_PAYLOAD_BYTES];
            int payload_len = 0;
            int drop_id = -1;
            int result = decode_frame(ctx->byte_buffer, ctx->byte_count, payload,
                                      sizeof(payload), &payload_len, &drop_id);
            int accepted = 0;

            if (result == 0 && drop_id >= 0) {
                unsigned char decrypted[MAX_PAYLOAD_BYTES];
                // payload already holds nonce + ciphertext + full tag.
                int dec_result = decrypt_payload(payload, payload_len, psk, psklen,
                                                 decrypted, sizeof(decrypted));

                if (dec_result >= 0) {
                    if (drop_id == MANIFEST_LEN_ID && dec_result == 20) {
                        ctx->manifest_len = ((unsigned int)decrypted[0] << 24) |
                                            ((unsigned int)decrypted[1] << 16) |
                                            ((unsigned int)decrypted[2] << 8) |
                                            (unsigned int)decrypted[3];
                        memcpy(ctx->manifest_hash, decrypted + 4, 16);
                        ctx->manifest_len_seen = 1;
                        accepted = 1;
                    } else if (drop_id == MANIFEST_HASH_ID && dec_result == 16) {
                        memcpy(ctx->manifest_hash + 16, decrypted, 16);
                        ctx->manifest_hash_seen = 1;
                        accepted = 1;
                        if (ctx->manifest_len_seen) {
                            if (publish_if_valid(ctx->manifest_len,
                                                 ctx->manifest_hash) == 0) {
                                ctx->manifest_len_seen = 0;
                                ctx->manifest_hash_seen = 0;
                            }
                        }
                    } else if (drop_id < MANIFEST_LEN_ID &&
                               (unsigned int)drop_id == ctx->expected_seq &&
                               dec_result <= CHUNK_BYTES) {
                        if (store_chunk((unsigned int)drop_id, decrypted,
                                        dec_result) == 0) {
                            ctx->expected_seq++;
                            accepted = 1;
                        }
                    }
                }
            }

            ctx->frame_ready = 0;
            demod_reset_frame(ctx);
            if (accepted) return 0;
        }
    }
    
    return bits_extracted > 0 ? 1 : 0;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    unsigned char psk[MAX_PSK_BYTES];
    size_t psklen = 0;
    if (load_psk(psk, sizeof(psk), &psklen) != 0) {
        fprintf(stderr, "refusing to start without a configured PSK\n");
        return 1;
    }

    init_crc16_table();

    printf("BugXhunter Audio Receiver - FSK Demodulator\n");
    printf("Sample rate: %.0f Hz, Window: %d samples (10ms)\n", SAMPLE_RATE, WINDOW_SAMPLES);
    printf("Mark freq: %.0f Hz, Space freq: %.0f Hz\n", MARK_FREQ, SPACE_FREQ);
    printf("PSK length: %zu bytes (from file)\n", psklen);
    
    DemodContext ctx;
    demod_init(&ctx);
    
    printf("\n--- Demodulation State Machine Ready ---\n");
    printf("States: SEARCH_PREAMBLE -> READ_BITS -> DECODE_FRAME\n");
    printf("Waiting for audio input...\n");
    
    printf("\nProcessing synthetic test frame...\n");
    
    int16_t test_samples[WINDOW_SAMPLES * 10];
    memset(test_samples, 0, sizeof(test_samples));
    
    int result = process_sample_buffer(test_samples, WINDOW_SAMPLES * 10, &ctx, psk, psklen);
    printf("Process result: %d (1=partial, 0=no data)\n", result);
    
    printf("\n--- Receiver Ready for Production ---\n");
    printf("In production: AAudio captures mic -> Goertzel detects bits -> "
           "frame decode -> decrypt -> store to %s (never exec)\n", OUT_PATH);
    
    return 0;
}
