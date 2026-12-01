# BugXhunter — Update Prompt for Andi Assistants

## Context
This is the BugXhunter repository (bugxhunter). It's a self-hosted red-team operations hub for the BugDeck Android app. It exposes an HTTP API for remote posture checks and Frida control, and serves the Frida web UI.

## Workspace
- Primary workspace: `bugXhunter-10b0de66` (more complete, modular Python server)
- Secondary: `bugxhunter` (minimal single-file server, used for C code development)

## Key Components
- **Python Server** (`bugxhunter/server.py`): Modular Starlette app with Frida, hooks, posture, privileges, scanners, drop chain
- **C Bootstrapper** (`c/bootstrapper/bootstrapper.c`): Launches frida-server, establishes reverse tunnel to operator
- **C Audio Receiver** (`c/receiver/audio_receiver.c`): FSK demodulator for covert audio drop chain
- **Android DropShim** (`android/dropshim/DropShim.kt`): Vibrator + magnetometer shim for Python protocol stack
- **Drop Chain** (`bugxhunter/drop/`): Crypto, framing, driver, policy, protocol modules

## Production Status (Updated)

All placeholder logic has been replaced with real implementations. The
transport, authentication and drop chain have been hardened to modern
defaults (see the Security posture section of README.md):

### C Code
- **audio_receiver.c**: Real demodulation state machine (SEARCH_PREAMBLE → READ_BITS → DECODE_FRAME), Goertzel with correct coefficient (2*cos(w)), 5-byte frame header matching Python, per-block SHA256 keystream, **full 32-byte HMAC-SHA256 verification**. SHA-256 now has correct carry/offset and message-schedule handling; known-answer tests cover `"abc"`, a 200-byte input, HMAC, and a Python-generated blob. Bounds are checked before every `memcpy` and buffer write. The PSK comes from a file named by `BUGXHUNTER_DROP_PSK_FILE`/`DROP_PSK_FILE` (no compiled-in key; exact 64-byte files are accepted). Received payloads are **stored, never executed** — the old `execve("/data/local/tmp/xbug-boot", ...)` path is gone. Sequence-based chunks land in a `.part` file and are published only after the two final manifest frames verify the whole-file SHA-256.
- **bootstrapper.c**: CLI-configurable operator host/port, real ASensorManager magnetometer integration, socket proxy loop, buffer overflow guard. SSH uses `known_hosts` with `StrictHostKeyChecking=yes`/`accept-new` (no bypass by default). `frida-server` binds `127.0.0.1:27042`, `--frida-path` is honored, and the fixed `DEADBEEF` handshake is removed — raw TCP is off unless explicitly enabled.
- **download.c**: TLS certificate + hostname verification by default (`--tls-ca` for a custom CA), auth token read from a `0600` file rather than argv, HTTP status/Content-Length checks, body-only streaming SHA-256, `O_NOFOLLOW` temporary file, and rename-on-success. `--insecure-http` is permitted only for loopback.

### Python
- **server.py**: Loopback bind by default; TLS via `--tls-cert`/`--tls-key` (plaintext non-loopback needs explicit `--insecure`). Constant-time token checks with `hmac.compare_digest`, no empty-token fail-open, tokens only in the `X-Auth-Token` header, per-IP rate limiting with a global sweep, exact-origin CORS (auth added first so CORS can answer unauthenticated preflights), and `/frida/control` gated behind `enable_frida_control` with a named action allowlist. `/frida/script`, `/drop/receive`, and `/frida/control` have hard body caps (413 above the limit); `/frida/page` is `no-store`/`no-referrer` and escapes injected tokens.
- **config.py**: `host=127.0.0.1`, `tls_cert`/`tls_key`, `allowed_origins=[]`, `enable_frida_control=False`, `rate_limit_per_minute`, `ssh_known_hosts`, `gadget_expected_sha256`, `frida_server_path`, no PSK default, `insecure_tls=False`. Secrets may come from env or a `0600` file; config.json should also be `0600`.
- **drop/crypto.py**: v2 wire format `nonce(8) + ciphertext + HMAC-SHA256(32)` with CSPRNG nonces (`secrets.token_bytes`) and constant-time verification. **This breaks compatibility with v1 blobs** (truncated 8-byte tag); upgrade both ends together. The emitter appends two manifest frames; the receiver publishes only the verified whole file.
- **drop/driver.py**: VibratorDriver delegates to AndroidCoil (DropShim socket).
- **reverse_ssh.py**: `sshpass` reads a password from a temporary `0600` file, not argv; `close()` removes it. `bootstrap.sh` likewise exports `AUTH_TOKEN` instead of passing `--token` on the command line. Setup scripts no longer print secrets and write `config.json`/`drop_psk.txt` as `0600`.

### Tests
- test_drop_crypto.py: 4/4 passing (v2 vectors)
- test_drop_framing.py: 7/7 passing
- test_audio_drop.py: 5/5 passing
- test_drop_client.py: 3/3 passing (Dropper surface and isolated bundle)
- test_receiver_crypto.c: 5 known-answer checks passing (SHA-256, HMAC, decrypt, tamper)
- hook lint: 10 hooks / 0 issues; selfcheck: 22 modules / 284 annotations resolved

### Remaining for Full Production
- AAudio real-time sample capture in audio_receiver (state machine ready for integration)
- Audio symbol timing is aligned: `frame_to_pulses()` now emits 0xA5 x6 (48 bits) and 0xFF x3 (24 bits) as one pulse per symbol, matching the C receiver's 10 ms windows and its sync/postamble checks. Verify with real audio hardware before field deployment.
- SSH reverse tunnel uses `known_hosts` verification; the raw TCP fallback is unauthenticated and disabled unless explicitly opted into
- VPN routing error recovery
- Scanner integration tests against real targets

## Build Commands
```bash
# C code — audio_receiver is plain C; bootstrapper needs Android NDK headers.
NDK_SYSROOT="$ANDROID_SDK_ROOT/ndk/27.3.13750724/toolchains/llvm/prebuilt/linux-x86_64/sysroot"
clang --sysroot="$NDK_SYSROOT" --target=aarch64-linux-android21 \
  -o audio_receiver c/receiver/audio_receiver.c -lm
clang --sysroot="$NDK_SYSROOT" --target=aarch64-linux-android21 \
  -I/usr/include -o bootstrapper c/bootstrapper/bootstrapper.c \
  c/bootstrapper/download.c -lm -lcrypto -lssl   # Android OpenSSL build

# Syntax check used in verification (no OpenSSL dev package needed if omitted):
clang -fsyntax-only -Wall -Wextra --sysroot="$NDK_SYSROOT" \
  --target=aarch64-linux-android21 -I/usr/include c/bootstrapper/*.c c/receiver/*.c

# Host-side crypto regression test for the receiver's hand-written SHA-256/HMAC:
gcc -std=c11 -Wall -Wextra -I c/receiver \
  -o /tmp/test_receiver_crypto tests/test_receiver_crypto.c -lm
/tmp/test_receiver_crypto

# Direct test runners used by the setup scripts (no pytest needed):
python3 tests/test_drop_crypto.py
python3 tests/test_drop_framing.py
python3 tests/test_audio_drop.py
python3 tests/test_drop_client.py

# Python (loopback by default; add --tls-cert/--tls-key to expose)
export AUTH_TOKEN=$(openssl rand -hex 16)
python3 -m bugxhunter.server
```

## Known Issues to Watch For
- Auth: server refuses to start with placeholder tokens; empty token means no access; token must be in `X-Auth-Token`; CORS preflights are unauthenticated by design and only exact origins get headers
- Audio: PSK is loaded from a file (`BUGXHUNTER_DROP_PSK_FILE`/`DROP_PSK_FILE` or `--psk-file`), no compiled-in key; setup scripts store it as `0600`
- Drop format: v2 uses a full 32-byte HMAC tag and CSPRNG nonce; v1 blobs are rejected, so upgrade all endpoints together. Multi-frame drops must finish with both manifest frames or nothing is published.
- Download: TLS by default; `--insecure-http` is loopback-only and a digest mismatch leaves only the `.download` temp file
- Tunnel: SSH verifies host keys against `known_hosts`; the raw TCP fallback has no authentication and is disabled unless `--insecure-raw-tunnel` is passed
- Magnetometer: ASensorEventQueue_getEvents may block — use non-blocking poll in production
