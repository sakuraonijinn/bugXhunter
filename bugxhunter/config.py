"""bugXhunter server configuration.

Loads from config.json if present, then applies environment overrides. The
config file lives next to the server on the host machine (Termux, Pi, VPS,
NixOS VM). It can contain a token or a PSK-file path, so keep it mode 0600;
the setup scripts do this, and environment values still take precedence.

Security defaults are fail-closed: the server binds only to loopback, CORS
is off, the hidden Frida control endpoint is disabled, scanner TLS is
verified, and no hard-coded PSK or keystore password is supplied. A drop
PSK is read from a file or the environment, never compiled in or printed.
"""

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Union


DEFAULT_CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

# Tokens that are obviously placeholders. Serving any of these would mean
# an API that anyone could read, so the server refuses to start with one.
PLACEHOLDER_TOKENS = frozenset({
    "", "change-me-12345", "change-me", "changeme", "secret", "password",
    "your-secret", "your-token", "token",
})

# A drop PSK is a real secret too. Never accept one of these as a key; an
# operator who leaves one in place must get a clear failure, not a silently
# forgeable drop channel.
PLACEHOLDER_PSKS = frozenset({
    "", "drop-secret", "change-me", "change-me-12345", "changeme", "secret",
    "password", "bugxhunter-drop-psk-32bytes-long!!",
})


def _env(name: str) -> str:
    """Read an override, accepting both NAME and BUGXHUNTER_NAME.

    Names are normalized to upper case so callers can pass either a
    field name (``enable_frida_control``) or an env-style name
    (``AUTH_TOKEN``) without changing which variable is read.
    """
    key = name.upper()
    return os.environ.get("BUGXHUNTER_" + key) or os.environ.get(key) or ""


def _env_bool(name: str) -> "bool | None":
    raw = _env(name)
    if not raw:
        return None
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_list(name: str) -> "list[str] | None":
    raw = _env(name)
    if not raw:
        return None
    return [item.strip() for item in raw.split(",") if item.strip()]


def _clean_origins(values: Any) -> List[str]:
    """Keep exact origins only. A '*' wildcard is never accepted here.

    CORS is off by default; an operator must name the exact origins that
    may call the API from a browser. Silently accepting '*' would turn a
    typo in config.json into a public cross-origin API.
    """
    if not isinstance(values, (list, tuple)):
        return []
    return [str(v).strip().rstrip("/") for v in values
            if str(v).strip() and str(v).strip() != "*"]


@dataclass
class Config:
    # ---- server ----
    # Loopback by default. Reaching the API from another host is an
    # explicit choice: use TLS and --insecure only when the operator
    # really means to expose plaintext.
    host: str = "127.0.0.1"
    port: int = 7080
    version: str = "1.0.0"
    auth_token: str = ""          # from env AUTH_TOKEN if not set here
    log_level: str = "info"

    # ---- transport hardening ----
    # Both must be set for TLS. uvicorn is started with ssl_certfile and
    # ssl_keyfile only when both are present.
    tls_cert: str = ""
    tls_key: str = ""
    # Exact browser origins allowed by CORS. Empty means no cross-origin
    # access; wildcards are rejected during loading.
    allowed_origins: List[str] = field(default_factory=list)
    # Per-IP sliding-window limit for requests that need auth. Zero or
    # negative disables the limiter (not recommended on a public host).
    rate_limit_per_minute: int = 60

    # ---- drop chain ----
    # Pre-shared key shared between transmitter (B) and receiver (C).
    # Required for /drop/receive HMAC validation and used by the bootstrapper.
    # Set DROP_PSK (or drop_psk_file) in the environment; there is no
    # usable compiled-in default.
    drop_psk: str = ""
    drop_psk_file: str = ""

    # ---- SSH ----
    # Path to a known_hosts file passed as UserKnownHostsFile / to Go's
    # knownhosts callback. Host-key checking is never disabled by default.
    ssh_known_hosts: str = field(
        default_factory=lambda: os.path.expanduser("~/.ssh/known_hosts"))

    # ---- scanners ----
    # TLS certificates are verified by default. Only an explicit
    # insecure_tls=true (or BUGXHUNTER_INSECURE_TLS=1) opts out.
    insecure_tls: bool = False

    # ---- frida ----
    frida_enabled: bool = True
    frida_port: int = 27042
    frida_web_ui: bool = True
    # Where the frida-server lives. "127.0.0.1" means this machine.
    # A PRoot VM cannot host a frida-server (it already holds the
    # ptrace slot), so it points at the real target instead.
    frida_host: str = "127.0.0.1"
    # Binary passed to frida.start(); override with FRIDA_SERVER_PATH.
    frida_server_path: str = "/data/local/tmp/frida-server"
    # "server" means a frida-server is being controlled.
    # "gadget" means the target loads Frida Gadget from inside its own
    # process, which needs no root. The process name is then "Gadget".
    frida_mode: str = "server"
    # The process name the target appears under in gadget mode. Frida
    # calls the gadget "Gadget" unless the config gives it a name.
    gadget_target: str = "Gadget"
    # The /frida/control route forwards raw actions to C over the reverse
    # tunnel. It is disabled by default and, when enabled, accepts only a
    # small explicit action allowlist.
    enable_frida_control: bool = False

    # ---- gadget binaries ----
    # SHA-256 expectations for downloaded Frida Gadget libraries. Either
    # an {abi: hexdigest} dict or a string path to a JSON/text hash file.
    # Downloads are rejected when there is no expectation for that ABI.
    gadget_expected_sha256: Union[Dict[str, str], str] = field(default_factory=dict)

    # ---- termux ----
    termux_enabled: bool = True
    termux_api_path: str = ""     # auto-detected if empty

    # ---- vpn ----
    vpn_enabled: bool = False
    vpn_mode: str = "tun"         # tun | proxy | off
    vpn_tunnel_if: str = ""       # auto-detected
    vpn_route_all: bool = True    # route all internet through VPN
    vpn_dns: List[str] = field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])

    # ---- local elevation ----
    # Paths to the elevation binaries, so an operator can point at a
    # specific one rather than relying on whatever PATH happens to
    # contain. A "su" that is really a wrapper around rish is fine:
    # the tier is decided by the uid it actually reports.
    su_path: str = ""
    rish_path: str = ""

    # ---- scanners ----
    scanner_threads: int = 4
    scanner_timeout_ms: int = 8000
    scanner_user_agent: str = (
        "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
    )

    # ---- enrolled targets ----
    targets: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    # ---- logging ----
    log_file: str = ""            # empty = stderr

    # ---- drop chain ----
    drop_store_dir: str = "/data/local/tmp/drops"


def _load_json(path: str) -> Dict[str, Any]:
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _read_secret_file(path: str) -> str:
    """Read a secret from a file, ignoring a single trailing newline."""
    try:
        with open(os.path.expanduser(path), "r", encoding="utf-8") as f:
            return f.read().rstrip("\r\n")
    except OSError:
        return ""


def load(path: str = None) -> Config:
    """Load a config, falling back to the defaults.

    ``path`` may be None, which means "use the packaged config.json".
    Passing None through to the file reader used to raise a TypeError
    and stop the server from starting at all.

    Precedence: dataclass defaults < config.json < environment.
    """
    if path is None:
        path = DEFAULT_CONFIG_PATH
    raw = _load_json(path)
    cfg = Config()

    # scalar overrides
    for k in (
        "host", "port", "log_level", "version",
        "termux_api_path",
        "vpn_mode", "vpn_tunnel_if",
        "su_path",
        "rish_path",
        "frida_port",
        "frida_host",
        "frida_server_path",
        "frida_mode",
        "gadget_target",
        "scanner_user_agent",
        "log_file",
        "drop_psk",
        "drop_psk_file",
        "drop_store_dir",
        "tls_cert",
        "tls_key",
        "ssh_known_hosts",
    ):
        if k in raw:
            setattr(cfg, k, raw[k])

    # bool overrides
    for k in (
        "termux_enabled", "vpn_enabled", "vpn_route_all",
        "frida_enabled", "frida_web_ui",
        "enable_frida_control", "insecure_tls",
    ):
        if k in raw:
            setattr(cfg, k, bool(raw[k]))

    # int overrides
    for k in (
        "scanner_threads", "scanner_timeout_ms",
        "rate_limit_per_minute",
    ):
        if k in raw:
            try:
                setattr(cfg, k, int(raw[k]))
            except Exception:
                pass

    # list overrides
    if "vpn_dns" in raw and isinstance(raw["vpn_dns"], list):
        cfg.vpn_dns = list(raw["vpn_dns"])
    if "allowed_origins" in raw:
        cfg.allowed_origins = _clean_origins(raw["allowed_origins"])

    # gadget hash expectations: dict or path to a hash file.
    if "gadget_expected_sha256" in raw:
        value = raw["gadget_expected_sha256"]
        if isinstance(value, dict):
            cfg.gadget_expected_sha256 = {str(k): str(v)
                                          for k, v in value.items()}
        elif isinstance(value, str) and value.strip():
            cfg.gadget_expected_sha256 = value.strip()

    # targets
    if "targets" in raw and isinstance(raw["targets"], dict):
        cfg.targets = raw["targets"]

    # auth_token from env wins over file.
    #
    # "token" is accepted as an alias because that is the key the
    # shipped config.json and config.example.json use. Without this the
    # token in the file was silently ignored and the server ran with
    # auth disabled, which is the worst possible way for it to fail.
    env_token = _env("AUTH_TOKEN")
    if env_token:
        cfg.auth_token = env_token
    elif "auth_token" in raw:
        cfg.auth_token = str(raw["auth_token"])
    elif "token" in raw:
        cfg.auth_token = str(raw["token"])

    # Drop PSK: environment wins, then an explicit file, then config.json.
    # Nothing here supplies a usable default key.
    env_psk_file = _env("DROP_PSK_FILE")
    env_psk = _env("DROP_PSK")
    if env_psk:
        cfg.drop_psk = env_psk
    elif env_psk_file:
        cfg.drop_psk_file = env_psk_file
        cfg.drop_psk = _read_secret_file(env_psk_file)
    elif cfg.drop_psk_file:
        cfg.drop_psk = _read_secret_file(cfg.drop_psk_file)

    # Remaining environment overrides. All are opt-in or tightening; the
    # only loosening one is INSECURE_TLS, which must be set explicitly.
    for name in ("host", "port", "tls_cert", "tls_key", "ssh_known_hosts",
                 "frida_server_path", "drop_store_dir", "log_level"):
        value = _env(name)
        if value:
            setattr(cfg, name, int(value) if name == "port" else value)
    origins = _env_list("ALLOWED_ORIGINS")
    if origins is not None:
        cfg.allowed_origins = _clean_origins(origins)
    for name in ("enable_frida_control", "insecure_tls"):
        value = _env_bool(name)
        if value is not None:
            setattr(cfg, name, value)
    value = _env("RATE_LIMIT_PER_MINUTE")
    if value:
        try:
            cfg.rate_limit_per_minute = int(value)
        except ValueError:
            pass
    hashes = _env("GADGET_EXPECTED_SHA256")
    if hashes:
        # A path to a hash file, or ABI=hex pairs separated by commas.
        if os.path.isfile(os.path.expanduser(hashes)):
            cfg.gadget_expected_sha256 = os.path.expanduser(hashes)
        elif "=" in hashes:
            expected = {}
            for pair in hashes.split(","):
                abi, sep, digest = pair.strip().partition("=")
                if sep and abi and digest:
                    expected[abi.strip()] = digest.strip()
            if expected:
                cfg.gadget_expected_sha256 = expected

    return cfg


def resolve_drop_psk(cfg: Config) -> bytes:
    """Return the configured PSK as bytes, or raise if it is unusable.

    The server calls this instead of reading ``cfg.drop_psk`` directly so
    a placeholder or an unreadable secret file fails closed.
    """
    secret = cfg.drop_psk or ""
    if not secret and cfg.drop_psk_file:
        secret = _read_secret_file(cfg.drop_psk_file)
    if secret.strip() in PLACEHOLDER_PSKS:
        raise ValueError("drop_psk is empty or a placeholder; set DROP_PSK "
                         "or drop_psk_file to a real secret")
    return secret.encode("utf-8")


# Module-level singleton, loaded at import time.
config: Config = load()
