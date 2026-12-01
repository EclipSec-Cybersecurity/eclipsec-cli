"""Local HTTP validation bridge for EclipSec local Docker challenges.

Listens on ``0.0.0.0:41977`` (configurable via ``ECLIPSEC_BRIDGE_PORT``) so
challenge containers or local web UIs running on the participant's machine can
verify flags through the authenticated CLI without ever receiving the user's
JWT token.

Security guarantees:
- Only loopback (``127.0.0.1``, ``::1``) and private Docker bridge subnets
  (``172.16.0.0/12``, ``192.168.0.0/16``, ``10.0.0.0/8``) are permitted; all
  other client IPs receive ``403 Forbidden``.
- ``GET /status`` never exposes the stored JWT token.
"""

import ctypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple

import requests

from . import __version__, config
from .api import ApiError, AuthError
from . import api

DEFAULT_BRIDGE_HOST = "0.0.0.0"
DEFAULT_BRIDGE_PORT = 41977
MAX_BODY_BYTES = 64 * 1024

_PRIVATE_BRIDGE_NETWORKS = (
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
)


class BridgeError(Exception):
    """Raised when the local validation bridge cannot be started or stopped."""


def get_bridge_port() -> int:
    """Return the configured bridge port (default 41977)."""
    raw = os.environ.get("ECLIPSEC_BRIDGE_PORT")
    if not raw:
        return DEFAULT_BRIDGE_PORT
    try:
        port = int(raw)
    except ValueError as exc:
        raise BridgeError(f"Invalid ECLIPSEC_BRIDGE_PORT value: {raw!r}") from exc
    if not (1 <= port <= 65535):
        raise BridgeError(f"ECLIPSEC_BRIDGE_PORT out of range (1-65535): {port}")
    return port


def pid_file() -> Path:
    """Return the path to ``bridge.pid`` inside the CLI config directory."""
    return config.config_dir() / "bridge.pid"


def log_file() -> Path:
    """Return the path to ``bridge.log`` inside the CLI config directory."""
    return config.config_dir() / "bridge.log"


def is_allowed_client(ip_str: str) -> bool:
    """Return True if *ip_str* is loopback or a private Docker bridge address."""
    if not ip_str:
        return False
    cleaned = ip_str.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in _PRIVATE_BRIDGE_NETWORKS)
    return False


def _cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Private-Network": "true",
    }


def _status_payload() -> Dict[str, Any]:
    return {
        "ok": True,
        "version": __version__,
        "authenticated": bool(config.get_token()),
        "username": config.get_username(),
        "api_url": config.get_api_url(),
    }


class BridgeRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler for the local EclipSec validation bridge."""

    server_version = f"EclipSecBridge/{__version__}"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if sys.stderr is not None:
            super().log_message(format, *args)

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        for header, value in _cors_headers().items():
            self.send_header(header, value)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reject_if_disallowed(self) -> bool:
        client_ip = self.client_address[0] if self.client_address else ""
        if not is_allowed_client(client_ip):
            self._send_json(403, {"ok": False, "message": "Forbidden"})
            return True
        return False

    def do_OPTIONS(self) -> None:  # noqa: N802
        if self._reject_if_disallowed():
            return
        self.send_response(204)
        for header, value in _cors_headers().items():
            self.send_header(header, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self._reject_if_disallowed():
            return
        path = self.path.split("?", 1)[0]
        if path == "/status":
            self._send_json(200, _status_payload())
            return
        self._send_json(404, {"ok": False, "message": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self._reject_if_disallowed():
            return
        path = self.path.split("?", 1)[0]
        if path != "/validate":
            self._send_json(404, {"ok": False, "message": "Not found"})
            return

        payload, error = self._read_json_body()
        if error is not None:
            self._send_json(
                400,
                {
                    "ok": False,
                    "is_correct": False,
                    "approved": False,
                    "message": error,
                },
            )
            return

        challenge_id = payload.get("challenge_id")
        flag = payload.get("flag")
        if not isinstance(challenge_id, str) or not challenge_id.strip():
            self._send_json(
                400,
                {
                    "ok": False,
                    "is_correct": False,
                    "approved": False,
                    "message": "Missing or invalid 'challenge_id'.",
                },
            )
            return
        if not isinstance(flag, str) or not flag.strip():
            self._send_json(
                400,
                {
                    "ok": False,
                    "is_correct": False,
                    "approved": False,
                    "message": "Missing or invalid 'flag'.",
                },
            )
            return

        try:
            res = api.submit_flag(challenge_id.strip(), flag)
        except AuthError as exc:
            self._send_json(
                401,
                {
                    "ok": False,
                    "is_correct": False,
                    "approved": False,
                    "message": str(exc),
                },
            )
            return
        except ApiError as exc:
            status = exc.status_code if isinstance(exc.status_code, int) and 400 <= exc.status_code < 600 else 502
            self._send_json(
                status,
                {
                    "ok": False,
                    "is_correct": False,
                    "approved": False,
                    "message": str(exc),
                },
            )
            return
        except requests.RequestException as exc:
            self._send_json(
                502,
                {
                    "ok": False,
                    "is_correct": False,
                    "approved": False,
                    "message": f"Backend request failed: {exc}",
                },
            )
            return

        is_correct = bool(res.get("is_correct"))
        self._send_json(
            200,
            {
                "ok": True,
                "is_correct": is_correct,
                "approved": is_correct,
                "message": res.get("message", ""),
                "points_awarded": res.get("points_awarded", 0),
                "new_total_score": res.get("new_total_score"),
                "username": config.get_username(),
            },
        )

    def _read_json_body(self) -> Tuple[Dict[str, Any], Optional[str]]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return {}, "Missing Content-Length header."
        try:
            length = int(raw_len)
        except ValueError:
            return {}, "Invalid Content-Length header."
        if length <= 0 or length > MAX_BODY_BYTES:
            return {}, f"Request body size must be between 1 and {MAX_BODY_BYTES} bytes."
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}, "Request body must be valid JSON."
        if not isinstance(data, dict):
            return {}, "Request JSON must be an object."
        return data, None


class BridgeHTTPServer(ThreadingHTTPServer):
    """Multi-threaded HTTP server with fast socket reuse."""

    allow_reuse_address = True
    daemon_threads = True


def create_server(host: str = DEFAULT_BRIDGE_HOST, port: Optional[int] = None) -> BridgeHTTPServer:
    """Create and bind a ``BridgeHTTPServer`` instance."""
    resolved_port = get_bridge_port() if port is None else port
    return BridgeHTTPServer((host, resolved_port), BridgeRequestHandler)


def _read_pid() -> Optional[int]:
    pf = pid_file()
    try:
        raw = pf.read_text(encoding="utf-8").strip()
        pid = int(raw)
        return pid if pid > 0 else None
    except (FileNotFoundError, ValueError, OSError):
        return None


def _write_pid(pid: int) -> None:
    pf = pid_file()
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(f"{pid}\n", encoding="utf-8")


def _remove_pid_if_matches(expected_pid: Optional[int] = None) -> None:
    pf = pid_file()
    try:
        if expected_pid is not None:
            current = _read_pid()
            if current != expected_pid:
                return
        pf.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _is_port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def is_bridge_running() -> bool:
    """Return True if the bridge PID file points to a live process."""
    pid = _read_pid()
    if pid is None:
        return False
    if _is_pid_alive(pid):
        return True
    # Clean up stale PID file when the process no longer exists.
    _remove_pid_if_matches(pid)
    return False


def _spawn_command() -> list:
    if getattr(sys, "frozen", False):
        return [sys.executable, "bridge", "start", "--foreground"]
    return [sys.executable, "-m", "eclipsec_cli.cli", "bridge", "start", "--foreground"]


def ensure_bridge_running(timeout: float = 3.0) -> bool:
    """Ensure the validation bridge is running in the background.

    Returns True if already running or started successfully.
    Raises ``BridgeError`` if launching the background daemon fails.
    """
    if is_bridge_running():
        return True

    port = get_bridge_port()
    lf = log_file()
    lf.parent.mkdir(parents=True, exist_ok=True)
    cmd = _spawn_command()

    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "nt":
        detached = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
        new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        popen_kwargs["creationflags"] = detached | new_group | no_window
    else:
        popen_kwargs["start_new_session"] = True

    with open(lf, "ab") as log_handle:
        popen_kwargs["stdout"] = log_handle
        popen_kwargs["stderr"] = subprocess.STDOUT
        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
        except OSError as exc:
            raise BridgeError(f"Failed to start validation bridge: {exc}") from exc

    _write_pid(proc.pid)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            _remove_pid_if_matches(proc.pid)
            raise BridgeError(f"Validation bridge exited prematurely with code {rc} (see {lf}).")
        if _is_port_open("127.0.0.1", port, timeout=0.15):
            return True
        time.sleep(0.1)

    return _is_pid_alive(proc.pid)


def stop_bridge(timeout: float = 3.0) -> bool:
    """Stop the running background bridge process if present.

    Returns True if a running process was stopped, False if it was not running.
    """
    pid = _read_pid()
    if pid is None:
        return False
    if not _is_pid_alive(pid):
        _remove_pid_if_matches(pid)
        return False

    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except OSError:
            pass
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            _remove_pid_if_matches(pid)
            return False
        except OSError as exc:
            raise BridgeError(f"Could not stop bridge process {pid}: {exc}") from exc

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and _is_pid_alive(pid):
            time.sleep(0.1)

        if _is_pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    _remove_pid_if_matches(pid)
    return True


def bridge_status() -> Dict[str, Any]:
    """Return status information about the local validation bridge."""
    port = get_bridge_port()
    running = is_bridge_running()
    pid = _read_pid() if running else None
    url = f"http://127.0.0.1:{port}"
    info: Dict[str, Any] = {
        "running": running,
        "pid": pid,
        "port": port,
        "url": url,
        "authenticated": bool(config.get_token()),
        "username": config.get_username(),
        "api_url": config.get_api_url(),
    }
    if running:
        try:
            resp = requests.get(f"{url}/status", timeout=1.5)
            if resp.ok:
                data = resp.json()
                if isinstance(data, dict):
                    info["reachable"] = True
                    info["version"] = data.get("version", __version__)
        except (requests.RequestException, ValueError):
            info["reachable"] = False
    return info


def run_bridge(host: str = DEFAULT_BRIDGE_HOST, port: Optional[int] = None) -> None:
    """Run the validation bridge HTTP server in the foreground."""
    server = create_server(host=host, port=port)
    current_pid = os.getpid()
    _write_pid(current_pid)

    def _handle_signal(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        _remove_pid_if_matches(current_pid)
