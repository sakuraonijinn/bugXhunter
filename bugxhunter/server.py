"""bugXhunter HTTP server.

Exposes a small API for remote posture checks and Frida control, and serves
the Frida web UI. Designed to run under Termux on the same device as the
Android app, or on a separate VPS.

Usage:
    # loopback, plaintext (the default)
    python3 -m bugxhunter.server
    # remote access, TLS required unless --insecure is given explicitly
    python3 -m bugxhunter.server --host 0.0.0.0 --tls-cert cert.pem \
        --tls-key key.pem
"""

import argparse
import hmac
import json
import os
import sys
import tempfile
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path

from .config import (
    Config, PLACEHOLDER_TOKENS, load as load_config, resolve_drop_psk,
)
from .frida import FridaClient
from .hooks import HookLibrary
from .posture import PostureCheck, under_proot
from .privileges import Privileges
from .scanners.credential import CredentialScanner
from .steps import guide as bug_steps_guide
from .scanners.config_audit import ConfigAudit
from .scanners.network import NetworkScan
from .scanners.vuln import VulnScanner
from .scanners.web import WebScanner
from .termux import termux_available
from .tools import ToolBridge
from .vpn import apply as vpn_apply
from .vpn import status as vpn_status
from .vpn import active_mode, proxy_url
from .drop.crypto import NONCE_LEN, TAG_LEN

from starlette.applications import Starlette
from starlette.routing import Route
from starlette.responses import HTMLResponse, JSONResponse
from starlette.middleware.cors import CORSMiddleware


# The hidden control endpoint forwards actions to the C listener through the
# reverse tunnel. Only these named actions may cross that boundary; unknown
# actions are rejected rather than forwarded as raw JSON. Disabled unless
# config.enable_frida_control is explicitly true.
FRIDA_CONTROL_ACTIONS = frozenset({"START_FRIDA", "STOP_FRIDA", "STATUS"})

# Loopback names are the only addresses considered safe for plaintext.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class Server:
    """Minimal HTTP server using only the standard library."""

    def __init__(self, config: Config):
        self.config = config
        self.frida = FridaClient(host=config.frida_host, port=config.frida_port)
        self.tools = ToolBridge()
        self.priv = Privileges(
            su_cmd=config.su_path or None,
            rish_cmd=config.rish_path or None,
        )
        self.hooks = HookLibrary()
        # Script results, keyed by id, newest last. Bounded so a long
        # running server cannot grow without limit.
        self._results = OrderedDict()
        self._result_lock = threading.Lock()
        self._result_seq = 0
        self._result_limit = 100
        self._handlers = {
            "GET": {
                "/health": self._health,
                "/status": self._status,
                "/diagnose": self._diagnose,
                "/frida/status": self._frida_status,
                "/frida/devices": self._frida_devices,
                "/frida/processes": self._frida_processes,
                "/frida/results": self._frida_results,
                # Not advertised in /status and not in the route list. This
                # is the operator's field guide; it is token-gated like the
                # rest, but it is deliberately off the beaten path.
                "/bugSteps": self._bug_steps,
                "/tools": self._tools,
                "/hooks": self._hooks,
                "/hooks/run": self._hooks_run,
                "/vpn": self._vpn,
                "/termux": self._termux,
            },
            "POST": {
                "/frida/start": self._frida_start,
                "/frida/stop": self._frida_stop,
                "/frida/script": self._frida_script,
            },
        }

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------
    def _check_auth(self, headers):
        """Constant-time token check. No token configured means no access.

        The token is read only from the X-Auth-Token header. A token in a
        query string would end up in logs and Referer headers, so it is
        never accepted there.
        """
        expected = self.config.auth_token.encode("utf-8")
        supplied = str(headers.get("X-Auth-Token", "")).encode("utf-8")
        if not expected:
            return False
        return hmac.compare_digest(supplied, expected)

    def _allowed_origin(self, handler):
        """Return the request Origin when it is explicitly allowlisted."""
        origin = handler.headers.get("Origin")
        if origin and origin in self.config.allowed_origins:
            return origin
        return None

    def _send(self, handler, status, payload, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
        # No wildcard CORS. The header is emitted only for an exact
        # allowlisted origin, and caches must vary on Origin.
        handler.send_header("Vary", "Origin")
        origin = self._allowed_origin(handler)
        if origin:
            handler.send_header("Access-Control-Allow-Origin", origin)
        handler.end_headers()
        handler.wfile.write(body)

    def _read_body(self, handler):
        length = int(handler.headers.get("Content-Length", 0))
        return handler.rfile.read(length) if length else b""

    # ------------------------------------------------------------------
    # Route dispatch
    # ------------------------------------------------------------------
    def dispatch(self, handler):
        method = handler.command
        path = handler.path.split("?", 1)[0]

        if not self._check_auth(handler.headers):
            self._send(handler, 401, {"error": "unauthorized"})
            return

        route = self._handlers.get(method, {}).get(path)
        if route is None and path.startswith("/frida/results/"):
            # Parameterised result lookup.
            route = self._handlers.get(method, {}).get("/frida/results")
        if route is None:
            self._send(handler, 404, {"error": "not found"})
            return

        try:
            body = self._read_body(handler)
            result = route(handler, body)
            self._send(handler, 200, result)
        except Exception as exc:
            self._send(handler, 500, {"error": str(exc)})

    # ------------------------------------------------------------------
    # Endpoints
    # ------------------------------------------------------------------
    def _health(self, handler, body):
        return {"ok": True, "version": self.config.version}

    def _status(self, handler, body):
        return {
            "version": self.config.version,
            "frida": self.frida.status(),
            "vpn": vpn_status(),
            "termux": termux_available(),
            "emulated": under_proot(),
            "privileges": self.priv.detect(),
            "privilege_detail": self.priv.report(),
            "frida_mode": self.config.frida_mode,
        }

    def _diagnose(self, handler, body):
        """Run posture checks and return findings."""
        posture = PostureCheck(priv=self.priv)
        findings = posture.run()
        return {"findings": findings, "privileges": self.priv.detect()}

    def _frida_status(self, handler, body):
        return self.frida.status()

    def _frida_start(self, handler, body):
        return self.frida.start(binary=self.config.frida_server_path)

    def _frida_stop(self, handler, body):
        return self.frida.stop()

    def _frida_devices(self, handler, body):
        return {"devices": self.frida.list_devices()}

    def _frida_processes(self, handler, body, device=None):
        """List processes on a device.

        The device comes from the ?device= query parameter, which the
        Android app sends. It is ignored when absent.

        In gadget mode the target loads Frida Gadget inside its own
        process, so the process list shows the app under the name
        "Gadget" rather than its package name.
        """
        if not device:
            device = self._query_param(handler, "device") or "local"
        result = {"processes": self.frida.list_processes(device), "device": device}
        if self.config.frida_mode == "gadget":
            result["mode"] = "gadget"
            result["target_name"] = self.config.gadget_target
        return result

    def _frida_script(self, handler, body):
        """Run a script against a process and keep the result.

        The script may be given as source text or as a path to a file on
        the server. The Android app sends source text; the CLI sends a
        path.
        """
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            return {"ok": False, "reason": "invalid JSON"}

        target = payload.get("target") or payload.get("process") or ""
        script = payload.get("script") or ""
        device = payload.get("device") or "local"

        if not target:
            return {"ok": False, "reason": "target is required"}
        if not script:
            return {"ok": False, "reason": "script is required"}

        script_path, cleanup = self._resolve_script(script)
        if script_path is None:
            return {"ok": False, "reason": "script could not be resolved"}

        try:
            result = self.frida.execute(target, script_path, device)
        finally:
            if cleanup:
                try:
                    os.unlink(script_path)
                except OSError:
                    pass

        result["target"] = target
        result["device"] = device
        result_id = self._store_result(target, device, result)
        result["result_id"] = result_id
        return result

    def _drop_receive(self, handler, body):
        """Accept a raw drop from C and store it only after MAC validation.

        Wire format (v2): nonce(8) || ciphertext || HMAC-SHA256(32).
        The old format used a truncated 8-byte tag; it is deliberately
        incompatible. A short tag is forgeable with a small number of
        guessed packets, so both sides must upgrade together.
        """
        import hashlib
        import struct
        try:
            psk = resolve_drop_psk(self.config)
        except ValueError as exc:
            return {"ok": False, "reason": str(exc)}
        # body is nonce(8) + ct + mac(32)
        if len(body) < NONCE_LEN + TAG_LEN:
            return {"ok": False, "reason": "payload too short"}
        nonce = body[:NONCE_LEN]
        mac = body[-TAG_LEN:]
        ct = body[NONCE_LEN:-TAG_LEN]
        expected = hmac.new(psk, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            return {"ok": False, "reason": "MAC mismatch"}
        # decrypt
        ks = bytearray()
        counter = 0
        while len(ks) < len(ct):
            ks.extend(hashlib.sha256(psk + nonce + struct.pack(">I", counter)).digest())
            counter += 1
        pt = bytes(c ^ k for c, k in zip(ct, ks[:len(ct)]))
        store_dir = self.config.drop_store_dir or "/data/local/tmp/drops"
        os.makedirs(store_dir, exist_ok=True)
        ts = int(time.time())
        path = os.path.join(store_dir, f"{ts}.bin")
        with open(path, "wb") as f:
            f.write(pt)
        return {"ok": True, "path": path, "size": len(pt)}

    def _frida_control(self, handler, body):
        """Forward a named, allowlisted control action to the C listener.

        The route is registered only when enable_frida_control is true;
        this second check keeps the handler safe if it is called directly.
        """
        if not self.config.enable_frida_control:
            return {"ok": False, "reason": "frida control is disabled"}
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            return {"ok": False, "reason": "invalid JSON"}
        if not isinstance(payload, dict):
            return {"ok": False, "reason": "payload must be an object"}
        action = payload.get("action", "")
        # A JSON object/array here is unhashable; reject non-strings before
        # the allowlist lookup so a malformed request cannot raise a 500.
        if not isinstance(action, str) or action not in FRIDA_CONTROL_ACTIONS:
            return {"ok": False, "reason": "action not allowed"}

        # Forward only the validated action to 127.0.0.1:7080 (C's
        # listener via the reverse tunnel), not arbitrary JSON.
        import socket
        try:
            request = json.dumps({"action": action}).encode()
            s = socket.create_connection(("127.0.0.1", 7080), timeout=5)
            try:
                s.sendall(request)
                chunks = []
                total = 0
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 64 * 1024:
                        return {"ok": False, "reason": "control response too large"}
                    chunks.append(chunk)
            finally:
                s.close()
            resp = b"".join(chunks)
            try:
                return json.loads(resp)
            except Exception:
                return {"ok": True, "raw": resp.decode("utf-8", "replace")}
        except Exception as e:
            return {"ok": False, "reason": str(e)}

    def _resolve_script(self, script):
        """Return (path, should_delete) for a script given as text or a path.

        For safety, a file path is accepted only when it resolves to a known
        hook in the library. Arbitrary server-side paths are rejected so an
        authenticated caller cannot probe/read files via Frida script loading.
        Everything else is treated as script source and written to a temp file.
        """
        if "\n" not in script and len(script) < 4096:
            meta = self.hooks.get(script)
            if meta:
                path = meta.get("path")
                try:
                    hooks_root = os.path.realpath(self.hooks.directory)
                    real = os.path.realpath(path)
                    if (real == hooks_root
                            or real.startswith(hooks_root + os.sep)) \
                            and os.path.isfile(real):
                        return real, False
                except OSError:
                    pass
            # Looks like a path but is not an allowed hook: reject it rather
            # than loading arbitrary server files.
            try:
                if os.path.isabs(script) or os.sep in script or script.endswith(".js"):
                    return None, False
            except Exception:
                return None, False
        try:
            handle = tempfile.NamedTemporaryFile(
                mode="w", suffix=".js", prefix="bugxhunter-", delete=False)
            with handle:
                handle.write(script)
            return handle.name, True
        except OSError:
            return None, False

    def _store_result(self, target, device, result):
        """Keep a script result and return its id."""
        with self._result_lock:
            self._result_seq += 1
            result_id = "r{0:06d}".format(self._result_seq)
            self._results[result_id] = {
                "result_id": result_id,
                "target": target,
                "device": device,
                "created": time.time(),
                "ok": bool(result.get("ok")),
                "stdout": result.get("stdout", ""),
                "stderr": result.get("stderr", ""),
            }
            while len(self._results) > self._result_limit:
                self._results.popitem(last=False)
        return result_id

    def _get_result(self, result_id):
        with self._result_lock:
            return self._results.get(result_id)

    def _frida_results(self, handler, body, result_id=None):
        """Serve a stored script result."""
        if not result_id:
            path = handler.path.split("?", 1)[0] if handler is not None else ""
            parts = path.strip("/").split("/")
            result_id = parts[2] if len(parts) > 2 else ""
        if not result_id:
            return {"ok": True, "results": []}
        stored = self._get_result(result_id)
        if stored is None:
            return {"ok": False, "reason": "no such result: {}".format(result_id)}
        return stored

    @staticmethod
    def _query_param(handler, name):
        """Read a query parameter from the request path."""
        if handler is None:
            return None
        path = getattr(handler, "path", "") or ""
        if "?" not in path:
            return None
        query = path.split("?", 1)[1]
        for pair in query.split("&"):
            key, _, value = pair.partition("=")
            if key == name:
                return value
        return None

    def _bug_steps(self, handler, body):
        """Return the operator field guide. Hidden from route listings."""
        return bug_steps_guide()

    def _tools(self, handler, body):
        """Report which Kali tools are reachable."""
        report = self.tools.available()
        return {
            "kali_root": self.tools.kali_root,
            "nethunter": self.tools._nethunter_path() is not None,
            "available": [name for name, meta in report.items()
                          if meta["available"]],
            "tools": report,
        }

    def _vpn(self, handler, body):
        """Report the live VPN state, and optionally change it."""
        mode = (body or b"").decode("utf-8", "replace").strip() or "auto"
        if mode not in ("auto", "off", "proxy", "tun"):
            return {"ok": False, "reason": "mode must be auto, off, proxy or tun"}
        result = vpn_apply(mode)
        result["status"] = vpn_status()
        return result

    def _termux(self, handler, body):
        """Termux device state: location, battery, wifi, clipboard, sms."""
        from . import termux
        if not termux.termux_available():
            return {
                "available": False,
                "reason": "the Termux:API add-on is not installed",
            }
        limit = 20
        if handler is not None:
            value = self._query_param(handler, "limit")
            if value and value.isdigit():
                limit = max(1, min(200, int(value)))
        return {
            "available": True,
            "api_path": termux.api_path(),
            "location": termux.location(),
            "battery": termux.battery(),
            "wifi": termux.wifi_info(),
            "clipboard": termux.clipboard_get(),
            "sms": termux.sms_inbox(limit=limit),
        }

    def _hooks(self, handler, body, name=""):
        """List the Frida hook library, or return one script.

        The stdlib dispatcher reaches this with a real handler, so the
        hook name is taken from the path.
        """
        name = ""
        if handler is not None:
            parts = handler.path.split("?", 1)[0].strip("/").split("/")
            if len(parts) > 1 and parts[1]:
                name = parts[1]
        return self._hooks_named(name)

    def _hooks_named(self, name):
        """Return the library manifest, or one hook's script."""
        if name:
            meta = self.hooks.get(name)
            if not meta:
                return {"error": "no such hook: {}".format(name)}
            return {
                "name": meta["name"],
                "sha256": meta["sha256"],
                "version": self.hooks.version(),
                "git_commit": self.hooks.git_commit(),
                "script": self.hooks.read(name),
            }
        return self.hooks.manifest()

    def _hooks_run(self, handler, body):
        """Run a named hook against a target process."""
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            return {"ok": False, "reason": "invalid JSON"}

        name = payload.get("hook", "")
        target = payload.get("target", "")
        device = payload.get("device", "local")
        args = payload.get("args", [])

        meta = self.hooks.get(name)
        if not meta:
            return {"ok": False, "reason": "no such hook: {}".format(name)}
        if not target:
            return {"ok": False, "reason": "target is required"}

        result = self.frida.execute(target, meta["path"], device)
        result["hook"] = meta["name"]
        result["sha256"] = meta["sha256"]
        result["version"] = self.hooks.version()
        return result


def make_server(config: Config):
    """Build a configured Server instance."""
    return Server(config)


def _json_route(method, *args, **kwargs):
    """Run a handler and turn a failure into a JSON error.

    Without this an exception in a handler becomes an opaque 500 with
    no body, and the operator cannot tell what went wrong.
    """
    try:
        return JSONResponse(method(*args, **kwargs))
    except Exception as exc:
        return JSONResponse(
            {"error": type(exc).__name__ + ": " + str(exc)},
            status_code=500,
        )


def make_app(config: Config):
    """Build the ASGI application for a given config.

    The app is built from the config rather than reading a module global,
    so that command-line overrides actually take effect. Previously the
    routes closed over a module-level config loaded at import time, and
    main() then served that app instead of the one it had just built,
    which meant --token and --frida-host were silently ignored.
    """
    server = make_server(config)

    # A placeholder token is a well-known credential. Refusing to serve is
    # better than serving an API that anyone can read.
    #
    # This is not raised here, because the module is imported by tooling
    # and by the ASGI app factory. The app answers every request with 503
    # and says why, so an operator who started it by mistake finds out
    # immediately. The command line entry point refuses to start at all.
    if config.auth_token in PLACEHOLDER_TOKENS:
        async def _refuse(request):
            return JSONResponse({
                "error": "the auth token is a placeholder; refusing to serve",
                "fix": ("set a real token with AUTH_TOKEN, --token, or the "
                        '"token" key in config.json'),
            }, status_code=503)

        refusing = Starlette(routes=[
            Route("/{path:path}", _refuse, methods=["GET", "POST"]),
        ])
        # Even the refusal response must not grant wildcard CORS.
        refusing.add_middleware(
            CORSMiddleware,
            allow_origins=list(config.allowed_origins),
            allow_methods=["GET", "POST"],
            allow_headers=["X-Auth-Token", "Content-Type"],
        )
        return refusing

    async def _health_route(request):
        return _json_route(server._health, None, b"")

    async def _status_route(request):
        return _json_route(server._status, None, b"")

    async def _diagnose_route(request):
        return _json_route(server._diagnose, None, b"")

    async def _frida_status_route(request):
        return _json_route(server._frida_status, None, b"")

    async def _frida_devices_route(request):
        return _json_route(server._frida_devices, None, b"")

    async def _frida_processes_route(request):
        device = request.query_params.get("device") or None
        return _json_route(server._frida_processes, None, b"", device)

    async def _frida_results_route(request):
        return _json_route(server._frida_results, None, b"")

    async def _frida_result_route(request):
        result_id = request.path_params.get("result_id", "")
        return _json_route(server._frida_results, None, b"", result_id)

    async def _frida_start_route(request):
        body = await _read_capped(request, 4096)
        return _too_large() if body is None else _json_route(
            server._frida_start, None, body)

    async def _frida_stop_route(request):
        body = await _read_capped(request, 4096)
        return _too_large() if body is None else _json_route(
            server._frida_stop, None, body)

    async def _read_capped(request, limit: int):
        """Read a request body with a hard cap; return None when too large.

        We stream the body instead of trusting Content-Length and instead of
        request.body(). A lying/absent header or a chunked transfer could
        otherwise materialise an unbounded body in memory before the size is
        checked. Returning None signals the caller to answer 413.
        """
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            return None
        got = 0
        chunks = []
        async for chunk in request.stream():
            got += len(chunk)
            if got > limit:
                return None
            chunks.append(chunk)
        return b"".join(chunks)

    def _too_large():
        return JSONResponse({"error": "request body too large"}, status_code=413)

    async def _frida_script_route(request):
        body = await _read_capped(request, 1024 * 1024)
        return _too_large() if body is None else _json_route(
            server._frida_script, None, body)

    async def _drop_receive_route(request):
        # nonce(8) + payload(<=64) + HMAC(32) is the largest valid v2 frame.
        body = await _read_capped(request, NONCE_LEN + 64 + TAG_LEN)
        return _too_large() if body is None else _json_route(
            server._drop_receive, None, body)

    async def _frida_control_route(request):
        body = await _read_capped(request, 4096)
        return _too_large() if body is None else _json_route(
            server._frida_control, None, body)

    async def _frida_page_route(request):
        # AuthMiddleware has already validated X-Auth-Token. Inject it into
        # the page so its JavaScript can call the API with the same header;
        # no token is needed in the URL, where it would leak into logs.
        page = Path(__file__).parent / "templates" / "frida.html"
        html = page.read_text(encoding="utf-8")
        token = request.headers.get("x-auth-token", "")
        injected = (json.dumps(token)
                    .replace("<", "\\u003c")
                    .replace("\u2028", "\\u2028")
                    .replace("\u2029", "\\u2029"))
        html = html.replace("__BUGXHUNTER_TOKEN__", injected)
        # The page contains a live credential: never let a browser or an
        # intermediary cache it, and never send it as a referrer.
        return HTMLResponse(html, headers={
            "Cache-Control": "no-store, max-age=0",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        })

    async def _bug_steps_route(request):
        """Hidden endpoint: the operator field guide."""
        return _json_route(server._bug_steps, None, b"")

    async def _tools_route(request):
        """Report which Kali tools are reachable."""
        return _json_route(server._tools, None, b"")

    async def _hooks_route(request):
        """List the Frida hook library."""
        return _json_route(server._hooks, None, b"")

    async def _hooks_name_route(request):
        """Return one hook's script, so a target can pull it."""
        return _json_route(server._hooks_named,
                           request.path_params["name"])

    async def _hooks_run_route(request):
        """Run a hook against a target process."""
        body = await _read_capped(request, 1024 * 1024)
        return _too_large() if body is None else _json_route(
            server._hooks_run, None, body)

    async def _vpn_route(request):
        """Report or change the VPN routing mode."""
        body = await _read_capped(request, 4096)
        return _too_large() if body is None else _json_route(
            server._vpn, None, body)

    async def _termux_route(request):
        """Report the Termux device state."""
        return _json_route(server._termux, None, b"")

    routes = [
        Route("/health", _health_route, methods=["GET"]),
        Route("/status", _status_route, methods=["GET"]),
        Route("/diagnose", _diagnose_route, methods=["GET"]),
        Route("/frida/status", _frida_status_route, methods=["GET"]),
        Route("/frida/devices", _frida_devices_route, methods=["GET"]),
        Route("/frida/processes", _frida_processes_route, methods=["GET"]),
        Route("/frida/results", _frida_results_route, methods=["GET"]),
        Route("/frida/results/{result_id}", _frida_result_route, methods=["GET"]),
        Route("/frida/start", _frida_start_route, methods=["POST"]),
        Route("/frida/stop", _frida_stop_route, methods=["POST"]),
        Route("/frida/script", _frida_script_route, methods=["POST"]),
        Route("/frida/page", _frida_page_route, methods=["GET"]),
        Route("/drop/receive", _drop_receive_route, methods=["POST"]),
        # Hidden Frida control is off by default; when enabled it still
        # accepts only the named actions in FRIDA_CONTROL_ACTIONS.
        # Hidden: the operator field guide. Deliberately last in the list
        # and absent from /status, so a casual endpoint sweep will not
        # find it.
        Route("/bugSteps", _bug_steps_route, methods=["GET", "POST"]),
        Route("/tools", _tools_route, methods=["GET"]),
        Route("/hooks", _hooks_route, methods=["GET"]),
        # /hooks/run must come before /hooks/{name} so "run" is not
        # captured as a hook name.
        Route("/hooks/run", _hooks_run_route, methods=["POST"]),
        Route("/hooks/{name}", _hooks_name_route, methods=["GET"]),
        Route("/vpn", _vpn_route, methods=["GET", "POST"]),
        Route("/termux", _termux_route, methods=["GET"]),
    ]
    if config.enable_frida_control:
        routes.append(Route("/frida/control", _frida_control_route,
                            methods=["POST"]))

    class AuthMiddleware:
        """Require a constant-time token match and apply a per-IP limit.

        /health stays public for link checks. Tokens are read only from a
        header, never from the query string, and a missing configured
        token is fail-closed. The rate limit is a sliding window keyed by
        the peer IP from the ASGI scope; forwarded headers are ignored so
        a client cannot spoof its way past the limit.
        """

        def __init__(self, app):
            self.app = app
            self.limit = config.rate_limit_per_minute
            self.expected = config.auth_token.encode("utf-8")
            self._hits = {}
            self._lock = threading.Lock()

        def _rate_limited(self, scope):
            if self.limit <= 0:
                return False
            client = scope.get("client") or ()
            ip = str(client[0]) if client else "unknown"
            now = time.monotonic()
            with self._lock:
                # Sweep every client, not just the one making this request.
                # Otherwise a caller rotating source IPs leaves stale
                # non-empty windows behind and the map grows without bound.
                for key, old in list(self._hits.items()):
                    while old and now - old[0] >= 60.0:
                        old.popleft()
                    if not old:
                        del self._hits[key]
                window = self._hits.setdefault(ip, deque())
                if len(window) >= self.limit:
                    return True
                window.append(now)
                if len(self._hits) > 4096:
                    oldest = sorted(self._hits,
                                    key=lambda k: self._hits[k][-1])
                    for key in oldest[:len(self._hits) - 4096]:
                        del self._hits[key]
            return False

        @staticmethod
        async def _deny(send, status, body):
            await send({
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"application/json")],
            })
            await send({"type": "http.response.body", "body": body})

        async def __call__(self, scope, receive, send):
            if scope["type"] != "http":
                await self.app(scope, receive, send)
                return
            path = scope.get("path", "")
            if path == "/health":
                await self.app(scope, receive, send)
                return
            if self._rate_limited(scope):
                await self._deny(
                    send, 429, b'{"error": "rate limit exceeded"}')
                return
            headers = dict(scope.get("headers") or [])
            token = headers.get(b"x-auth-token", b"")
            if not self.expected or not hmac.compare_digest(token, self.expected):
                await self._deny(send, 401, b'{"error": "unauthorized"}')
                return
            await self.app(scope, receive, send)

    application = Starlette(routes=routes)
    # Add auth FIRST so CORS ends up outermost. A browser preflights the
    # X-Auth-Token header with an unauthenticated OPTIONS request; if auth
    # were outermost it would reject the preflight with 401 before CORS
    # could answer it, making allowed_origins unusable.
    application.add_middleware(AuthMiddleware)
    # Explicit origins only; an empty list means no browser can make a
    # cross-origin request against this API.
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(config.allowed_origins),
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["X-Auth-Token", "Content-Type"],
        allow_credentials=False,
    )
    return application


# Module-level config + app, for `uvicorn bugxhunter.server:app`.
_config = load_config()
_server = make_server(_config)
app = make_app(_config)


def main():
    parser = argparse.ArgumentParser(description="bugXhunter server")
    parser.add_argument("--host", default=None,
                        help="bind address (default: 127.0.0.1 from config)")
    parser.add_argument("--port", type=int, default=None,
                        help="listen port (default: 7080 from config)")
    parser.add_argument("--config", default=None)
    parser.add_argument("--token", default=None)
    parser.add_argument("--tls-cert", default=None,
                        help="TLS certificate (with --tls-key enables HTTPS)")
    parser.add_argument("--tls-key", default=None,
                        help="TLS private key (with --tls-cert enables HTTPS)")
    parser.add_argument("--insecure", action="store_true",
                        help="explicitly allow plaintext on a non-loopback host")
    parser.add_argument("--vpn", action="store_true",
                        help="route outbound traffic through a VPN tunnel")
    parser.add_argument("--vpn-mode", default=None,
                        choices=("auto", "off", "proxy", "tun"),
                        help="how to route outbound traffic")
    parser.add_argument("--frida-host", default=None,
                        help="frida-server host (default: this machine)")
    args = parser.parse_args()

    config = load_config(args.config)
    if args.token:
        config.auth_token = args.token
    if args.host:
        config.host = args.host
    if args.port:
        config.port = args.port
    if args.tls_cert:
        config.tls_cert = args.tls_cert
    if args.tls_key:
        config.tls_key = args.tls_key
    if args.frida_host:
        config.frida_host = args.frida_host
    if args.vpn_mode:
        config.vpn_mode = args.vpn_mode
    if args.vpn:
        config.vpn_enabled = True
        if config.vpn_mode == "off":
            config.vpn_mode = "auto"

    # TLS needs both halves of the key pair; a partial configuration is a
    # mistake, not a reason to fall back to plaintext.
    if bool(config.tls_cert) != bool(config.tls_key):
        print("refusing to start: --tls-cert and --tls-key must be set together.")
        raise SystemExit(2)
    tls_enabled = bool(config.tls_cert and config.tls_key)
    if (config.host not in LOOPBACK_HOSTS and not tls_enabled
            and not args.insecure):
        print("refusing to bind {} in plaintext. Use --tls-cert/--tls-key, "
              "or --insecure to accept the risk explicitly.".format(config.host))
        raise SystemExit(2)

    # A placeholder token is a well-known credential. The command line
    # entry point refuses to start rather than serving one.
    if config.auth_token in PLACEHOLDER_TOKENS:
        print("refusing to start: the auth token is a placeholder.")
        print("set a real token with AUTH_TOKEN, --token, or the "
              '"token" key in config.json')
        raise SystemExit(2)

    server = make_server(config)

    # Put the traffic routing into the requested mode.
    #
    # The result is reported, not discarded. A requested mode that could
    # not be applied says so, rather than the server quietly running in
    # the clear and looking protected.
    vpn_result = vpn_apply(config.vpn_mode or "auto")
    if vpn_result.get("note"):
        print("vpn: {} (requested {})".format(
            vpn_result.get("applied"), vpn_result.get("requested")))
        print("vpn: " + vpn_result["note"])
    else:
        print("vpn: mode {}".format(vpn_result.get("applied")))

    # Start Frida server if not running.
    #
    # Only in local mode. A remote frida-server belongs on the target,
    # and a PRoot guest cannot host one at all.
    if server.frida.is_local and not server.frida.status().get("running"):
        server.frida.start(binary=config.frida_server_path)

    import uvicorn
    # Serve an app built from THIS config, so --token, --frida-host,
    # --vpn and the TLS flags actually take effect.
    uvicorn.run(
        make_app(config), host=config.host, port=config.port,
        ssl_certfile=config.tls_cert or None,
        ssl_keyfile=config.tls_key or None,
    )


if __name__ == "__main__":
    main()
