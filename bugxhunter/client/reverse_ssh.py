"""Reverse SSH tunnel support.

Establishes a reverse tunnel from the target device back to the operator's
machine so the bugXhunter server (running on the operator host) can reach
services on the target without opening inbound ports on the target's network.

Usage:
    tunnel = ReverseSSH(host="operator.example.com", port=22,
                        user="operator", key="/path/to/key")
    tunnel.connect(remote_port=7080)
    # now localhost:7080 on the operator host forwards to the target
    tunnel.close()
"""

import os
import shutil
import subprocess
import tempfile
import time


def host_key_args(known_hosts=None, strict=None):
    """Return ssh/scp options that always verify the server host key.

    The known-hosts path comes from the explicit argument, then config or
    the environment. StrictHostKeyChecking is 'yes' when a known_hosts
    file exists, otherwise 'accept-new' for first use: the key is pinned
    on that first connection and checked on every later one. It is never
    'no', and UserKnownHostsFile is never /dev/null.
    """
    if not known_hosts:
        from ..config import config as app_config
        known_hosts = (os.environ.get("BUGXHUNTER_SSH_KNOWN_HOSTS")
                       or os.environ.get("SSH_KNOWN_HOSTS")
                       or app_config.ssh_known_hosts)
    path = os.path.expanduser(known_hosts or "~/.ssh/known_hosts")
    mode = strict or ("yes" if os.path.isfile(path) else "accept-new")
    if mode not in ("yes", "accept-new"):
        raise ValueError("StrictHostKeyChecking must be yes or accept-new")
    if mode == "accept-new":
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
    return ["-o", "UserKnownHostsFile=" + path,
            "-o", "StrictHostKeyChecking=" + mode]


def _insert_forward(args, spec):
    """Insert a -R forward before the destination argument."""
    args[-1:-1] = ["-R", spec]
    return args


class ReverseSSH:
    """Manage a reverse SSH tunnel from the target to the operator host."""

    def __init__(self, host, port=22, user=None, key=None,
                 password=None, proxy_command=None, known_hosts=None):
        self.host = host
        self.port = port
        self.user = user or "operator"
        self.key = key
        self.password = password
        self.proxy_command = proxy_command
        self.known_hosts = known_hosts
        self._proc = None
        self._tunnels = []
        self._password_file = None

    def _sshpass_prefix(self):
        """sshpass reads the password from a 0600 file, never from argv."""
        if not self.password or not shutil.which("sshpass"):
            return []
        if self._password_file is None:
            fd, self._password_file = tempfile.mkstemp(prefix="xbug-ssh-")
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(self.password)
        return ["sshpass", "-f", self._password_file]

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------
    def _build_base_args(self):
        args = ["ssh"]
        if self.key:
            args.extend(["-i", self.key])
        # A password in argv is visible to every local user via ps.
        prefix = self._sshpass_prefix()
        if prefix:
            args = prefix + args
        args.extend(["-p", str(self.port)])
        args.extend(host_key_args(self.known_hosts))
        args.extend([
            "-o", "LogLevel=ERROR",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-N",  # no command, just tunnel
        ])
        if self.proxy_command:
            # Passed as one argv element; ssh parses it, no shell here.
            args.extend(["-o", "ProxyCommand=" + self.proxy_command])
        args.append("{}@{}".format(self.user, self.host))
        return args

    def connect(self, remote_port=7080, local_port=None):
        """Open a reverse tunnel: operator:remote_port -> target:local_port.

        Uses SSH RemoteForward so the operator host's remote_port is
        forwarded back to the target's local_port.
        """
        if local_port is None:
            local_port = remote_port  # symmetric by default

        args = self._build_base_args()
        # -R remote_port:localhost:local_port, as separate argv items so
        # no string is ever interpreted by a shell.
        _insert_forward(args, "{}:localhost:{}".format(remote_port, local_port))

        self._proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
        self._tunnels.append((remote_port, local_port))

        # Give the tunnel a moment to establish.
        time.sleep(1)
        return self._proc.poll() is None

    def connect_multi(self, forwards):
        """Open a single tunnel carrying several port forwards.

        ``forwards`` is a list of ``(remote_port, local_port)`` pairs. One
        SSH process is spawned with one ``-R`` per pair, which matters
        because every extra SSH process is another thing to leak if the
        client dies without closing it.

        Returns (ok, reason). A process that is merely alive is not
        enough: ssh exits quickly on a rejected key or a remote port it
        cannot bind, and reporting that as a working tunnel sends the
        operator down a path that cannot succeed.
        """
        if not forwards:
            return False, "no forwards requested"

        args = self._build_base_args()
        for remote_port, local_port in forwards:
            _insert_forward(args, "{}:localhost:{}".format(remote_port, local_port))

        # Capture stderr so a failure can say why. A file is used rather
        # than a pipe because a pipe fills up and blocks.
        log_path = os.path.join(
            tempfile.gettempdir(), "xbug-ssh-{}.log".format(os.getpid()))
        self._log_path = log_path
        log = open(log_path, "w+")
        self._log_handle = log
        self._proc = subprocess.Popen(
            args, stdout=subprocess.DEVNULL, stderr=log)

        # Give the tunnel a moment to establish, then check it is still
        # running. A rejected key or a port it cannot bind makes ssh
        # exit straight away.
        time.sleep(1.5)
        if self._proc.poll() is not None:
            log.seek(0)
            detail = log.read().strip().splitlines()
            reason = detail[-1][:200] if detail else "ssh exited immediately"
            self.close()
            return False, reason

        self._tunnels.extend(forwards)
        return True, ""

    def run_command(self, command, timeout=15):
        """Run a command on the target over SSH and return its output.

        This is how the Frida server gets started on the target. The
        operator cannot spawn ``/data/local/tmp/frida-server`` locally,
        so it has to happen on the device.
        """
        args = ["ssh"]
        if self.key:
            args.extend(["-i", self.key])
        prefix = self._sshpass_prefix()
        if prefix:
            args = prefix + args
        args.extend(["-p", str(self.port)])
        args.extend(host_key_args(self.known_hosts))
        args.extend([
            "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=5",
            "-o", "BatchMode=yes",
            "{}@{}".format(self.user, self.host),
            command,  # a single argv item; ssh sends it as the remote command
        ])
        try:
            out = subprocess.run(args, capture_output=True, text=True,
                                 timeout=timeout)
            return {
                "ok": out.returncode == 0,
                "stdout": out.stdout,
                "stderr": out.stderr,
                "code": out.returncode,
            }
        except subprocess.TimeoutExpired:
            return {"ok": False, "stdout": "", "stderr": "timeout", "code": -1}
        except OSError as exc:
            return {"ok": False, "stdout": "", "stderr": str(exc), "code": -1}

    def connect_dynamic(self, remote_port=7080):
        """Open a dynamic SOCKS proxy via reverse tunnel.

        The operator host's remote_port becomes a SOCKS proxy that routes
        through the target's network.
        """
        args = self._build_base_args()
        _insert_forward(args, "{}:127.0.0.1:1080".format(remote_port))

        self._proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
        self._tunnels.append((remote_port, "socks"))
        time.sleep(1)
        return self._proc.poll() is None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def is_alive(self):
        return self._proc is not None and self._proc.poll() is None

    def close(self):
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        self._tunnels = []
        if self._password_file:
            try:
                os.unlink(self._password_file)
            except OSError:
                pass
            self._password_file = None
        handle = getattr(self, "_log_handle", None)
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass
            self._log_handle = None
        path = getattr(self, "_log_path", None)
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
            self._log_path = None

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def test_connectivity(self):
        """Quick check that the SSH host is reachable."""
        args = ["ssh"]
        if self.key:
            args.extend(["-i", self.key])
        args.extend(["-p", str(self.port)])
        args.extend(host_key_args(self.known_hosts))
        args.extend([
            "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=5",
            "-o", "BatchMode=yes",
            "{}@{}".format(self.user, self.host),
            "echo", "ok",
        ])
        try:
            out = subprocess.run(args, capture_output=True, text=True, timeout=10)
            return out.returncode == 0 and "ok" in out.stdout
        except (OSError, subprocess.TimeoutExpired):
            return False
