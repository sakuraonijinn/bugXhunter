# bugXhunter

Self-hosted red-team operations hub for the [BugDeck](https://github.com/bugtraqapps/bugDeck) Android app.

Run it on the same device as the app (via Termux) or on a separate VPS. It exposes a small HTTP API for remote posture checks and Frida control, and serves the Frida web UI.

## Features

- **Remote posture checks** — run the same device-fingerprinting checks the Android app does locally, but on an enrolled target device
- **Frida control** — start/stop the Frida server, list devices and processes, execute scripts
- **Reverse SSH tunneling** — tunnel traffic from the target back to the operator host without opening inbound ports
- **VPN routing** — route all server traffic through a VPN tunnel for stealth
- **Web application scanning** — debug-endpoint discovery, CORS checks, security-header audit
- **Vulnerability probes** — differential SQLi, reflected XSS, path traversal, LFI
- **Credential exposure scanning** — find secrets in files and blobs
- **Configuration auditing** — TLS version floors, debug flags, missing security headers

## Quick start

```bash
# On the target device (Termux):
pkg install python-uvicorn
pip install uvicorn starlette aiohttp
git clone https://github.com/bugtraqapps/bugxhunter
cd bugxhunter
cp config.example.json config.json   # edit with your token
export AUTH_TOKEN=$(openssl rand -hex 16)   # a real secret, never a placeholder
python3 -m bugxhunter.server                 # binds 127.0.0.1:7080 by default
```

For remote access, add `--tls-cert cert.pem --tls-key key.pem`. The server
refuses a plaintext bind on a non-loopback address unless `--insecure` is
passed explicitly. Then in the BugDeck Android app, configure the Device tab
and Frida tab with the server URL and token.

## Security posture

The defaults are deliberately fail-closed:

- **Loopback bind** — the server listens on `127.0.0.1` only. TLS is enabled by supplying both `--tls-cert` and `--tls-key`; a partial configuration or a plaintext non-loopback bind is a startup error unless `--insecure` is explicit.
- **Authentication** — every non-`/health` request requires the `X-Auth-Token` header, compared in constant time with `hmac.compare_digest`. Placeholder tokens are rejected at startup, an empty token means *no* access, and tokens are never accepted in a query string (where they would land in logs and `Referer` headers).
- **Rate limiting** — a per-IP sliding window (`rate_limit_per_minute`, default 60/minute) caps authenticated requests. Forwarded headers are ignored so the limit cannot be spoofed.
- **CORS** — no wildcard origins. Cross-origin browser access is possible only for exact origins in `allowed_origins`; by default CORS is off.
- **Hidden control endpoint** — `/frida/control` is registered only when `enable_frida_control` is explicitly true, and then accepts only the named actions `START_FRIDA`, `STOP_FRIDA` and `STATUS`.
- **SSH host keys** — every SSH/scp path uses a `known_hosts` file with `StrictHostKeyChecking=yes` (or `accept-new` on first use). `StrictHostKeyChecking=no` and `UserKnownHostsFile=/dev/null` are not defaults; they exist only behind explicit insecure flags.
- **Drop channel** — the PSK has no compiled-in default (set `DROP_PSK`, `DROP_PSK_FILE`, or `drop_psk_file`), and the wire format is v2: a full 32-byte HMAC-SHA256 tag with a CSPRNG nonce. The old truncated 8-byte tag was forgeable and is no longer accepted; all drop endpoints must be upgraded together. Multi-frame drops end with two manifest frames and are published only after the whole assembled file matches its SHA-256; a partial or tampered transfer never becomes executable.
- **Secret handling** — setup scripts write tokens and PSKs to mode-`0600` files and never echo or pass them in argv. The audio transmitter and native drop agent read the PSK from a file (`--psk-file` / `BUGXHUNTER_DROP_PSK_FILE`); passwords for `sshpass` come from a temporary `0600` file.
- **Downloads** — `c/bootstrapper/download.c` verifies TLS certificates and hostnames by default, reads the auth token from a protected file, hashes only the response body, and publishes the file only when its SHA-256 matches. Plain HTTP is refused except for loopback with `--insecure-http`; use `--tls-ca` on hosts without a system CA bundle.
- **Scanners** — outbound TLS certificates are verified by default. Disabling verification requires an explicit `insecure_tls` config flag.
- **Gadget builds** — downloaded Gadget binaries are checked against configured SHA-256 expectations before injection, and signing never uses a fixed password: supply one explicitly or a random one is generated and reported.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                bugXhunter Server                      │
│  server.py    ← HTTP API + Frida web UI              │
│  frida.py     ← Frida server lifecycle               │
│  posture.py   ← device fingerprint checks            │
│  vpn.py       ← VPN tunnel routing                   │
│  termux.py    ← Termux package management            │
│  http.py      ← HTTP client for the scanners         │
│  client/      ← smart client with auto-provisioning  │
│    smart.py   ← goal-oriented API                     │
│    reverse_ssh.py ← reverse tunnel support           │
│    cli.py     ← operator CLI (`python3 -m bugxhunter.client`) │
│  steps.py     ← operator field guide (hidden)        │
│  scanners/    ← network, web, vuln, cred, config     │
└──────────────────────┬──────────────────────────────┘
                       │  HTTP + X-Auth-Token
                       ▼
┌─────────────────────────────────────────────────────┐
│              BugDeck Android App                      │
│  Device tab  → /diagnose                             │
│  Frida tab   → /frida/page                           │
└─────────────────────────────────────────────────────┘
```

## Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | no | Link status check |
| GET | `/status` | yes | Server info, Frida status |
| GET | `/diagnose` | yes | Run posture checks |
| GET | `/frida/status` | yes | Frida server state |
| POST | `/frida/start` | yes | Start Frida |
| POST | `/frida/stop` | yes | Stop Frida |
| GET | `/frida/devices` | yes | List devices |
| GET | `/frida/processes` | yes | List processes |
| POST | `/frida/script` | yes | Execute script |
| GET | `/frida/page` | yes | Frida web UI (the Android app sends the token as a header; the page uses it for its own API calls) |
| POST | `/drop/receive` | yes | Store a drop after full 32-byte HMAC verification |

`/health` is the only public route. `/bugSteps` (the field guide) and
`/frida/control` are hidden: the latter exists only when
`enable_frida_control` is set and accepts a small named action allowlist.

## Working against a remote target

Three roles, one tunnel:

```
Target (frida-server :27042)
   │  ssh -N -R 27042:localhost:27042 operator@host     ← outbound, target-initiated
   ▼
Operator (127.0.0.1:27042 → target :27042)               ← FridaClient binds here
   │
   ▼
Server host (:7080)   ← /status, /diagnose, /frida/* API
```

The target never needs an inbound port. It dials the operator, and the
operator's `27042` is forwarded to the target's Frida server, so
`FridaClient` reaches the target transparently through `127.0.0.1`.

The SSH connection verifies the operator's host key against your
`known_hosts` file (configured with `ssh_known_hosts` or the
`BUGXHUNTER_SSH_KNOWN_HOSTS` environment variable). A first connection pins
the key with `accept-new`; later connections fail on a changed key. If you
must bypass this, it is an explicit per-tool insecure flag, never a default.

Two forwards are carried by a single SSH process: `7080` for the server
API and `27042` for Frida. Starting `frida-server` happens *on the
target* over SSH — spawning it locally is the one move that looks right
and silently does nothing.

The native bootstrapper fetches `frida-server` from the operator without
putting the token in argv:

```bash
download operator.example 7080 ./auth_token.txt <expected-sha256> --tls-ca ./ca.pem
# loopback lab only: append --insecure-http
```

It verifies the certificate/hostname, requires HTTP 200 and a matching
body length, hashes the body (not headers), and renames the temporary
file into place only after the digest matches. `auth_token.txt` and
`config.json` should be mode `0600`.

## Local privileges (root / Shizuku)

The server uses the best local elevation it can find, and reports which
tier it got in `/status` under `privileges`.

| Tier | Via | Gives | Enables |
|------|-----|-------|---------|
| `root` | `su` | uid 0 | everything, including Frida |
| `shizuku` | `rish` | uid 2000, shell | package enumeration, `dumpsys`, device-admin and lock-screen state |
| `plain` | — | the app's own uid | the unprivileged posture checks and every network scanner |

The tiers are **not** interchangeable. Shizuku gives shell privileges,
which is enough to enumerate packages and read `dumpsys` output. It is
*not* enough to ptrace another app's process, so **it does not help
with Frida** — the target still needs root and the `frida-server` binary.

Set up Shizuku so Termux can use it:

```bash
termux-setup-storage
# In the Shizuku app: "Use Shizuku in terminal apps" -> Export files
cp ~/storage/downloads/rish $PREFIX/bin/
cp ~/storage/downloads/rish_shizuku.dex $PREFIX/lib/
rish                    # first run does the binder setup
rish -c 'id -u'         # should print 2000
```

With that in place the posture checks enumerate installed packages,
flag Magisk/Frida/VPN apps, list debuggable apps and read the device
administrator and lock-screen state — none of which an app-level check
can see.

`xbug privileges` reports the tier, the evidence behind it, and what to
do next:

```json
{
  "tier": "shizuku",
  "evidence": "/data/data/com.termux/files/usr/bin/rish gives uid 2000",
  "can_ptrace_other_apps": false
}
```

**The tier is decided by the uid a binary actually reaches, not by its
name.** A `su` in the project directory that is really a wrapper around
`rish` is therefore reported as the shell tier, not as root — which is
the honest answer, and the one that matters.

**It still does not help with Frida.** The blocker there is the `ptrace`
scope policy: since Android 9 a process may only `ptrace` a descendant
or a same-UID peer, so uid 2000 is refused just as firmly as any other
uid. The only way Shizuku changes that is if the Shizuku service itself
is running as root — check with `rish -c id -u`:

| `rish -c id -u` | Meaning | Frida |
|---|---|---|
| `2000` | Shizuku on a user build | still blocked — use Frida Gadget |
| `0` | Shizuku started with root | `frida-server` works |

`su_path` and `rish_path` in `config.json` let you point at a specific
binary instead of relying on `PATH`.

**This is orthogonal to the network plane.** A VPN or WireGuard link
carries the traffic; Shizuku only decides how much the server can see
about its own device. Use both, for different jobs.

## Running the server on a PRoot VM (second Android)

A PRoot userland on another Android makes a cheap, self-contained server.
It is a Linux box, though, and three things follow from that.

**A frida-server cannot run inside PRoot.** PRoot already occupies the
ptrace slot, so a frida-server spawned in the guest cannot instrument a
host process. The VM must therefore be a Frida *client*: point it at a
frida-server running natively on the target.

```bash
pkg install proot proot-distro termux-api
proot-distro install ubuntu
proot-distro login ubuntu

apt update && apt install -y python3 python3-pip
pip3 install uvicorn starlette aiohttp
git clone https://github.com/bugtraqapps/bugxhunter && cd bugxhunter
cp config.example.json config.json    # set the token
```

Bind the Termux prefix so `termux-*` tools and `pkg` work in the guest,
and bind `/system` and `/property` so `pm` and `getprop` work:

```bash
proot-distro login ubuntu --bind /data/data/com.termux/files/usr
proot-distro login ubuntu --bind /system --bind /property
```

Then point the Frida client at the target and start the server:

```bash
export AUTH_TOKEN=your-token
python3 -m bugxhunter.server --tls-cert cert.pem --tls-key key.pem \
  --frida-host 10.0.0.42
```

| | Native Android / Termux | PRoot VM |
|---|---|---|
| Frida | spawns `frida-server` locally | drives a remote one; `start()` refuses with a reason |
| Network | works | works — socket syscalls pass through |
| `TracerPid` check | meaningful | always non-zero, PRoot is the tracer → reported as INFO |
| `pm` / `getprop` checks | meaningful | degrade to INFO unless `/system` is bound |
| Speed | native | slower, everything is under ptrace |

`/status` reports `emulated: true` when it detects a PRoot userland, and
`frida.mode` reports `local` or `remote`.

## The hook library

Nine Frida scripts ship in `bugxhunter/hooks/`, each with a header saying what it does and how to run it:

| Hook | What it does |
|------|--------------|
| `ssl_pinning_bypass` | defeats certificate pinning (OkHttp, Conscrypt, TrustManager) |
| `root_detection` | finds how the app decides it is rooted, and prints the stack for each check |
| `crypto_hook` | captures keys, plaintext and ciphertext from the JCA |
| `keystore_hook` | watches Android Keystore use, flags software keys |
| `network_capture` | shows requests and responses without a proxy in the path |
| `file_access` | watches disk reads and writes, plus every SQL statement |
| `shared_prefs_dump` | dumps SharedPreferences and watches writes |
| `anti_debug_bypass` | stops the app noticing it is being instrumented |
| `method_trace` | traces every call to one class, with timings |

```bash
xbug hooks list
xbug hooks show ssl_pinning_bypass
xbug hooks pull --dest ./hooks
xbug hooks run ssl_pinning_bypass --target com.example.app
```

The server serves them too, so a target can pull them over the tunnel without git:

```
GET /hooks              manifest: every hook with its SHA-256
GET /hooks/{name}       one script, with its hash
POST /hooks/run         {"hook": "...", "target": "com.example.app"}
```

**Why not gists.** A gist is mutable and has no history, so "the script was in a gist" is not evidence of what ran against a target. A gist URL fetched at execution time is a remote-code-execution path by design — anyone who can edit the gist runs code on your target. Here every hook carries a SHA-256 and the library carries a version that is the hash of all of them, so a finding cites an exact script and two runs of the same version are comparable.

### Checking the hooks without a device

The hooks need a live app to run against, which makes it easy to ship one that never installs a single hook. `xbug hooks lint` checks them statically:

```bash
$ xbug hooks lint
{"checked": 10, "failed": 0, "results": []}
```

It catches the failure modes that otherwise only show up on a target:

- **syntax errors** — parsed with `node --check`
- **hooks on a dispatcher** — `X.method.overload(...).implementation = ...` throws at runtime when the method is overloaded; the overload has to be saved first
- **self-recursion** — a replacement that calls the method it replaces
- **the same method hooked twice** in one file, which nests the replacements
- **no `Purpose:`/`Usage:` header**, so a reader cannot tell what the script does

Each hook is also required to print a completion message, so a *partial* install is visible in the output rather than looking like a clean run. A hook that skips a target says so:

```
[ssl-pinning] skipped com.android.org.conscrypt.TrustManagerImpl.checkTrustedRecursive: ...
```

When a hook fails with "no such overload", the reason is almost always a version difference. `discover_overloads` prints the real signatures for the build you actually have:

```bash
xbug hooks run discover_overloads --target com.example.app --class com.example.Api
```

## Dropping the agent on a target

The client is **stdlib-only** — no third-party imports anywhere in `bugxhunter/client/`. So the target needs nothing but Python 3 and SSH. No git, no pip, no packages.

```bash
xbug drop --host 10.0.0.42 --user operator --key ~/.ssh/id_ed25519
```

That builds a 56K tarball of the whole package, pushes it over `scp`, unpacks it, and **verifies the hook library's content hash on the far side matches the local one** — so you know the scripts on the device are the scripts you reviewed. The `scp`/`ssh` destination is passed as an argv element (quoted for the remote shell, never interpreted locally), and the operator's host key is checked against `known_hosts`.

Drops use v2 framing: `nonce(8) || ciphertext || HMAC-SHA256(32)`. Both ends must run the v2 code — the old truncated 8-byte tag is rejected. Configure the shared secret with `DROP_PSK`, `DROP_PSK_FILE`, or `drop_psk_file`; there is no usable default. Setup scripts store it in a mode-`0600` file, so prefer a path over putting the secret on the command line:

```bash
export BUGXHUNTER_DROP_PSK_FILE="$PWD/drop_psk.txt"
python3 -m bugxhunter.client.drop_audio --elf c/bootstrapper/bootstrapper.elf \
  --psk-file "$BUGXHUNTER_DROP_PSK_FILE"
# native agent: xbug-drop -host operator.example -psk-file ./drop_psk.txt
```

Each ELF chunk is at most 24 plaintext bytes. After the chunks, the sender emits two manifest frames (total length + first 16 digest bytes, then the last 16 digest bytes). The receiver assembles the chunk sequence into a `.part` file and renames it to the output path only when SHA-256 of the whole file matches the manifest. Out-of-order chunks are ignored, so replaying an old frame cannot truncate a newer payload.

```bash
# on the target
~/xbug/run.sh hooks list
~/xbug/run.sh hooks pull
```

## VPN routing

The server can route its outbound traffic through a tunnel, and it says what it actually managed to do rather than assuming:

```bash
python3 -m bugxhunter.server --vpn --vpn-mode proxy
xbug vpn                 # report the live state
xbug vpn --mode tun      # request a mode
```

| Mode | What it does | Needs |
|------|--------------|-------|
| `auto` | uses whatever is already up | — |
| `proxy` | sets `ALL_PROXY`/`HTTPS_PROXY`, which urllib and every subprocess inherit | a reachable SOCKS5 proxy, e.g. Tor on 9050 |
| `tun` | verifies the default route goes through a tunnel | the VPN app up, and root to have set the route |
| `off` | removes the proxy environment | — |

`GET /vpn` returns `requested`, `applied` and a `note`. If you ask for `tun` and the route is not tunnelled, the note says so — a tunnel interface that is up but unused does not count as `tun`.

**On the root question:** *reading* the interface list does not need root. *Setting up* a tunnel needs either root or a VPN app — an app using Android's `VpnService` has the OS create the interface and the routes on its behalf, so no root is involved. Root is only needed to wire the routing up by hand with iptables.

**"No interfaces" is not the same as "no tunnel".** The status reports `interfaces_readable`. When that is false, the server could not read the interface list at all — `ip` returns "Cannot bind netlink socket: Permission denied" on some Android configurations — and the mode is reported as `unknown` rather than `off`. A `/proc/net/dev` fallback covers the case where netlink is blocked but proc is readable.

## Termux device state

On a Termux host the server can read the device's own sensors through the Termux:API add-on:

```bash
xbug termux
xbug termux --limit 50
```

`GET /termux` returns location, battery, wifi, the clipboard and the SMS inbox. Without the add-on installed it says `available: false` rather than returning empty fields that look like real readings.

## Rootless instrumentation (Frida Gadget)

**`frida-server` cannot run without root.** It injects by ptracing a process it does not own, and Android has restricted `ptrace` to a process's own descendants since Android 9. There is no way around that requirement, and anyone claiming otherwise is shipping something that does not work.

**Frida Gadget is the rootless equivalent.** It is a shared library that loads *inside* the target's own process, so it needs no privilege the app does not already have.

```bash
xbug gadget check                              # what is installed on this host
xbug gadget build app.apk --abi arm64 --version 17.24.3
xbug gadget install gadget-signed.apk --forward
```

The pipeline is real: `apktool` decodes the APK, the gadget is downloaded and decompressed into `lib/<abi>/`, the manifest is patched to point at the gadget's config, `apktool` rebuilds, `zipalign` aligns, and the result is signed — v2/v3 with `apksigner`, or v1 with `jarsigner` as a fallback, with a warning that v1 may be refused.

Before a gadget is injected, its SHA-256 is checked against `gadget_expected_sha256` in `config.json` (either a `{abi: hexdigest}` map or a path to a hash file). Downloads with no expectation, or with a mismatched hash, are refused. No fixed keystore password is used: pass one explicitly, or let the tool generate a random one and report it in the result so you can re-sign later.

**On an arm host, pass your own `aapt2`:** `--aapt /path/to/aapt2`. apktool ships an x86_64 `aapt2`, which cannot run on a phone or an arm workstation, and the rebuild fails with a bare "No such file or directory". The CI job for this pipeline runs on x86_64, where apktool's own binary works.

**The cost is the signature.** The APK is re-signed, so an app that checks its own signature, or that talks to a backend pinning the signature, will notice. That is a property of the technique, not a fault in the tooling. It suits testing builds you control.

The server then drives the gadget over the forwarded port, and the target appears as the process named `Gadget`:

```bash
python3 -m bugxhunter.server --frida-host 127.0.0.1
xbug hooks run ssl_pinning_bypass --target Gadget
```

**Other rootless paths, and their limits:**

| Path | Needs | Limit |
|------|-------|-------|
| Frida Gadget | `apktool`, re-signing | the signature changes |
| `run-as <pkg>` | the app is debuggable | only your own debuggable builds |
| An emulator | an emulator with root | not the real device, so no real hardware attestation |

Shizuku does not help here: shell privileges cannot `ptrace` another app's process.

## Operator CLI

```bash
export BUGXHUNTER_HOST=http://server-host:7080
export BUGXHUNTER_TOKEN=your-token
export BUGXHUNTER_SSH=operator-host        # for the reverse tunnel
export BUGXHUNTER_KEY=~/.ssh/id_ed25519

python3 -m bugxhunter.client steps          # the field guide, works offline
python3 -m bugxhunter.client status         # server + Frida state
python3 -m bugxhunter.client diagnose       # posture findings
python3 -m bugxhunter.client devices        # Frida-visible devices
python3 -m bugxhunter.client frida start    # start frida-server on the target
python3 -m bugxhunter.client frida exec com.example.app hook.js
python3 -m bugxhunter.client scan web https://target.example
```

## The field guide

`bugSteps` is the operator's field guide: nine phases from standing up
the server to tearing down, each with the command, the expected result
and a verification, plus troubleshooting for the five failure modes that
actually bite.

It is served from a hidden endpoint and is deliberately absent from
`/status`, so a casual endpoint sweep will not find it. It is still
token-gated.

```bash
curl -s -H "X-Auth-Token: $BUGXHUNTER_TOKEN" \
  http://$BUGXHUNTER_HOST/bugSteps
```

The same content is bundled locally, so `xbug steps` works with no
server running.

## License

MIT
