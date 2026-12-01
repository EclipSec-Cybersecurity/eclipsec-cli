import io
import json
import os
import stat
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests
from click.testing import CliRunner

from eclipsec_cli import __version__, api, bridge, config, runner
from eclipsec_cli.cli import main


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("ECLIPSEC_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ECLIPSEC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("ECLIPSEC_TOKEN", raising=False)
    monkeypatch.delenv("ECLIPSEC_API_URL", raising=False)
    monkeypatch.delenv("ECLIPSEC_BRIDGE_PORT", raising=False)
    monkeypatch.delenv("USERPROFILE", raising=False)
    (tmp_path / "home").mkdir(parents=True, exist_ok=True)
    yield


@pytest.fixture
def live_bridge():
    server = bridge.create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


# ── Bridge IP allowlist & HTTP endpoints ─────────────────────────────────────


def test_is_allowed_client():
    allowed = [
        "127.0.0.1",
        "127.0.0.5",
        "::1",
        "::ffff:127.0.0.1",
        "172.16.0.1",
        "172.17.0.2",
        "172.31.255.254",
        "192.168.1.50",
        "10.0.0.42",
    ]
    denied = [
        "8.8.8.8",
        "203.0.113.10",
        "172.15.255.254",
        "172.32.0.1",
        "169.254.169.254",
        "2001:db8::1",
        "",
        "not-an-ip",
    ]
    for ip in allowed:
        assert bridge.is_allowed_client(ip) is True, f"Expected {ip} to be allowed"
    for ip in denied:
        assert bridge.is_allowed_client(ip) is False, f"Expected {ip} to be denied"


def test_bridge_status_endpoint_never_exposes_token(live_bridge):
    base_url, _ = live_bridge
    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.super-secret-jwt-payload.signature"
    config.set_api_url("https://api.example.test")
    config.save_credentials(secret_jwt, "alice")

    resp = requests.get(f"{base_url}/status", timeout=5)
    assert resp.status_code == 200
    assert resp.headers["Access-Control-Allow-Origin"] == "*"
    assert resp.headers["Access-Control-Allow-Methods"] == "GET, POST, OPTIONS"
    assert resp.headers["Access-Control-Allow-Headers"] == "Content-Type"
    assert resp.headers["Access-Control-Allow-Private-Network"] == "true"

    data = resp.json()
    assert data == {
        "ok": True,
        "version": __version__,
        "authenticated": True,
        "username": "alice",
        "api_url": "https://api.example.test",
    }
    assert secret_jwt not in resp.text
    assert "token" not in data


def test_bridge_status_unauthenticated(live_bridge):
    base_url, _ = live_bridge
    resp = requests.get(f"{base_url}/status", timeout=5)
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["authenticated"] is False
    assert data["username"] is None


def test_bridge_options_preflight(live_bridge):
    base_url, _ = live_bridge
    resp = requests.options(f"{base_url}/validate", timeout=5)
    assert resp.status_code == 204
    assert resp.headers["Access-Control-Allow-Origin"] == "*"
    assert resp.headers["Access-Control-Allow-Private-Network"] == "true"


def test_bridge_validate_success_and_errors(live_bridge, monkeypatch):
    base_url, _ = live_bridge
    config.save_credentials("tok-123", "alice")

    def fake_submit(challenge_id, flag):
        assert challenge_id == "web-sqli-001"
        if flag == "EclipSec{good}":
            return {
                "is_correct": True,
                "message": "Correct flag!",
                "points_awarded": 100,
                "new_total_score": 250,
            }
        return {
            "is_correct": False,
            "message": "Incorrect flag.",
            "points_awarded": 0,
            "new_total_score": 150,
        }

    monkeypatch.setattr(api, "submit_flag", fake_submit)

    ok_resp = requests.post(
        f"{base_url}/validate",
        json={"challenge_id": "web-sqli-001", "flag": "EclipSec{good}"},
        timeout=5,
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json() == {
        "ok": True,
        "is_correct": True,
        "approved": True,
        "message": "Correct flag!",
        "points_awarded": 100,
        "new_total_score": 250,
        "username": "alice",
    }

    bad_resp = requests.post(
        f"{base_url}/validate",
        json={"challenge_id": "web-sqli-001", "flag": "EclipSec{bad}"},
        timeout=5,
    )
    assert bad_resp.status_code == 200
    assert bad_resp.json()["is_correct"] is False
    assert bad_resp.json()["approved"] is False

    # AuthError -> 401
    monkeypatch.setattr(
        api,
        "submit_flag",
        lambda cid, flag: (_ for _ in ()).throw(api.AuthError("Not logged in.")),
    )
    unauth_resp = requests.post(
        f"{base_url}/validate",
        json={"challenge_id": "web-sqli-001", "flag": "EclipSec{x}"},
        timeout=5,
    )
    assert unauth_resp.status_code == 401
    assert unauth_resp.json() == {
        "ok": False,
        "is_correct": False,
        "approved": False,
        "message": "Not logged in.",
    }

    # ApiError -> preserves status code
    monkeypatch.setattr(
        api,
        "submit_flag",
        lambda cid, flag: (_ for _ in ()).throw(api.ApiError("Too many attempts", status_code=429)),
    )
    rate_resp = requests.post(
        f"{base_url}/validate",
        json={"challenge_id": "web-sqli-001", "flag": "EclipSec{x}"},
        timeout=5,
    )
    assert rate_resp.status_code == 429
    assert rate_resp.json() == {
        "ok": False,
        "is_correct": False,
        "approved": False,
        "message": "Too many attempts",
    }

    # Malformed request body -> 400
    missing_resp = requests.post(f"{base_url}/validate", json={"challenge_id": "x"}, timeout=5)
    assert missing_resp.status_code == 400
    assert missing_resp.json()["ok"] is False


def _invoke_handler_raw(client_ip: str, method: str, path: str, body: bytes = b"") -> bytes:
    handler = bridge.BridgeRequestHandler.__new__(bridge.BridgeRequestHandler)
    handler.client_address = (client_ip, 55555)
    handler.path = path
    handler.request_version = "HTTP/1.1"
    handler.command = method
    handler.requestline = f"{method} {path} HTTP/1.1"
    handler.headers = {"Content-Length": str(len(body))} if body else {}
    handler.rfile = io.BytesIO(body)
    handler.wfile = io.BytesIO()
    handler._headers_buffer = []
    getattr(handler, f"do_{method}")()
    return handler.wfile.getvalue()


def test_bridge_rejects_non_private_ip(monkeypatch):
    called = False

    def fail_submit(*_args, **_kwargs):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(api, "submit_flag", fail_submit)

    raw_get = _invoke_handler_raw("8.8.8.8", "GET", "/status")
    assert b"403 Forbidden" in raw_get
    assert b'"ok": false' in raw_get.lower()

    raw_post = _invoke_handler_raw(
        "203.0.113.5",
        "POST",
        "/validate",
        b'{"challenge_id":"c1","flag":"EclipSec{x}"}',
    )
    assert b"403 Forbidden" in raw_post
    assert called is False

    raw_opt = _invoke_handler_raw("8.8.8.8", "OPTIONS", "/validate")
    assert b"403 Forbidden" in raw_opt


def test_bridge_port_env_validation(monkeypatch):
    assert bridge.get_bridge_port() == 41977
    monkeypatch.setenv("ECLIPSEC_BRIDGE_PORT", "42000")
    assert bridge.get_bridge_port() == 42000
    monkeypatch.setenv("ECLIPSEC_BRIDGE_PORT", "bad")
    with pytest.raises(bridge.BridgeError):
        bridge.get_bridge_port()


def test_bridge_pid_lifecycle(monkeypatch):
    # Stale PID file gets cleaned up
    pf = bridge.pid_file()
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text("999999\n", encoding="utf-8")
    monkeypatch.setattr(bridge, "_is_pid_alive", lambda pid: False)
    assert bridge.is_bridge_running() is False
    assert not pf.exists()

    # ensure_bridge_running spawns detached process and writes bridge.pid
    fake_proc = MagicMock()
    fake_proc.pid = 42424
    fake_proc.poll.return_value = None
    monkeypatch.setattr(bridge.subprocess, "Popen", lambda *a, **kw: fake_proc)
    monkeypatch.setattr(bridge, "_is_port_open", lambda host, port, timeout=0.15: True)
    assert bridge.ensure_bridge_running() is True
    assert pf.read_text(encoding="utf-8").strip() == "42424"

    # bridge_status reports running when alive
    alive = True
    monkeypatch.setattr(bridge, "_is_pid_alive", lambda pid: alive and pid == 42424)
    monkeypatch.setattr(
        bridge.requests,
        "get",
        lambda url, timeout=1.5: MagicMock(ok=True, json=lambda: {"version": __version__}),
    )
    st = bridge.bridge_status()
    assert st["running"] is True
    assert st["pid"] == 42424
    assert st["reachable"] is True

    # stop_bridge terminates process and removes bridge.pid
    killed = []

    def fake_kill(pid, sig):
        nonlocal alive
        killed.append((pid, sig))
        alive = False

    if os.name != "nt":
        monkeypatch.setattr(bridge.os, "kill", fake_kill)
    else:
        monkeypatch.setattr(bridge.subprocess, "run", lambda *a, **kw: setattr(__import__("builtins"), "_", None))
        alive = False

    assert bridge.stop_bridge() is True
    assert not pf.exists()
    if os.name != "nt":
        assert killed and killed[0][0] == 42424


# ── MFA & auth link ──────────────────────────────────────────────────────────


def test_api_verify_mfa_posts_expected_payload(monkeypatch):
    captured = {}

    class _FakeResp:
        status_code = 200
        ok = True
        content = b'{"access_token":"jwt-mfa","user":{"username":"alice"}}'

        def json(self):
            return json.loads(self.content.decode())

    def fake_post(url, json=None, headers=None, timeout=None):
        captured["url"] = url
        captured["json"] = json
        return _FakeResp()

    config.set_api_url("https://api.example.test")
    monkeypatch.setattr(api.requests, "post", fake_post)

    res = api.verify_mfa("mfa-token-xyz", "123456")
    assert captured["url"] == "https://api.example.test/api/v1/auth/mfa/verify"
    assert captured["json"] == {"mfa_token": "mfa-token-xyz", "code": "123456"}
    assert res["access_token"] == "jwt-mfa"


def test_cli_auth_login_mfa_flow(monkeypatch):
    monkeypatch.setattr(
        api,
        "login",
        lambda u, p: {"mfa_required": True, "mfa_token": "mfa-tok-1"},
    )
    verify_calls = []

    def fake_verify(mfa_token, code):
        verify_calls.append((mfa_token, code))
        return {"access_token": "jwt-after-mfa", "user": {"username": "alice"}}

    monkeypatch.setattr(api, "verify_mfa", fake_verify)

    runner_cli = CliRunner()
    result = runner_cli.invoke(
        main,
        ["auth", "login", "-u", "alice", "-p", "hunter2"],
        input="654321\n",
    )
    assert result.exit_code == 0, result.output
    assert "MFA Code (6 digits or backup code)" in result.output
    assert verify_calls == [("mfa-tok-1", "654321")]
    assert config.get_token() == "jwt-after-mfa"
    assert config.get_username() == "alice"


def test_cli_auth_link_explicit_file_links_deletes_and_starts_challenge(tmp_path, monkeypatch):
    link_path = tmp_path / "eclipsec-link.json"
    link_path.write_text(
        json.dumps(
            {
                "token": "jwt-link-1",
                "api_url": "https://ctf.example.test",
                "username": "bob",
                "challenge_id": "web-sqli-001",
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(api, "me", lambda: {"username": "bob", "score": 50})
    bridge_calls = []
    monkeypatch.setattr(bridge, "ensure_bridge_running", lambda: bridge_calls.append(True) or True)
    monkeypatch.setattr(
        api,
        "start_instance",
        lambda cid: {
            "status": "running",
            "challenge": {"slug": cid, "repository": "ElRetrillo/retos_ctf", "path": "web/sqli-001"},
        },
    )
    chal_dir = tmp_path / "chal"
    chal_dir.mkdir()
    (chal_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    monkeypatch.setattr("eclipsec_cli.cli.download_challenge", lambda repo, path, slug: chal_dir)
    up_calls = []
    monkeypatch.setattr("eclipsec_cli.cli.up", lambda d: up_calls.append(d))
    monkeypatch.setattr("eclipsec_cli.cli.target_port", lambda d: 8080)

    res = CliRunner().invoke(main, ["auth", "link", str(link_path)])
    assert res.exit_code == 0, res.output
    assert not link_path.exists()
    assert config.get_api_url() == "https://ctf.example.test"
    assert config.get_token() == "jwt-link-1"
    assert config.get_username() == "bob"
    if os.name != "nt":
        mode = stat.S_IMODE(config._credentials_file().stat().st_mode)
        assert mode == 0o600
    assert len(bridge_calls) >= 1
    assert up_calls == [chal_dir]
    assert "http://localhost:8080" in res.output


def test_cli_auth_link_auto_discovery_and_no_start(tmp_path, monkeypatch):
    home = Path(os.environ["HOME"])
    downloads = home / "Downloads"
    descargas = home / "Descargas"
    downloads.mkdir(parents=True, exist_ok=True)
    descargas.mkdir(parents=True, exist_ok=True)

    older = downloads / "eclipsec-link-old.json"
    older.write_text(json.dumps({"token": "old-tok"}), encoding="utf-8")
    newer = descargas / "eclipsec-link-2.json"
    newer.write_text(
        json.dumps({"token": "new-tok", "challenge_id": "web-sqli-001"}),
        encoding="utf-8",
    )
    now = time.time()
    os.utime(older, (now - 100, now - 100))
    os.utime(newer, (now, now))

    monkeypatch.setattr(api, "me", lambda: {"username": "carol"})
    monkeypatch.setattr(bridge, "ensure_bridge_running", lambda: True)
    started = []
    monkeypatch.setattr(api, "start_instance", lambda cid: started.append(cid) or {})

    res = CliRunner().invoke(main, ["auth", "link", "--no-start"])
    assert res.exit_code == 0, res.output
    assert config.get_token() == "new-tok"
    assert config.get_username() == "carol"
    assert not newer.exists()
    assert older.exists()
    assert started == []


def test_cli_auth_link_invalid_token_preserves_file_and_clears_creds(tmp_path, monkeypatch):
    link_path = tmp_path / "eclipsec-link.json"
    link_path.write_text(json.dumps({"token": "bad-tok"}), encoding="utf-8")
    monkeypatch.setattr(api, "me", lambda: (_ for _ in ()).throw(api.AuthError("Invalid token")))

    res = CliRunner().invoke(main, ["auth", "link", str(link_path)])
    assert res.exit_code == 1
    assert link_path.exists()
    assert config.get_token() is None


# ── CLI bridge & challenge start/runner integration ──────────────────────────


def test_cli_bridge_commands(monkeypatch):
    monkeypatch.setattr(bridge, "is_bridge_running", lambda: False)
    monkeypatch.setattr(bridge, "ensure_bridge_running", lambda: True)
    monkeypatch.setattr(
        bridge,
        "bridge_status",
        lambda: {
            "running": True,
            "pid": 1234,
            "port": 41977,
            "url": "http://127.0.0.1:41977",
            "authenticated": False,
            "username": None,
            "api_url": config.DEFAULT_API_URL,
        },
    )
    monkeypatch.setattr(bridge, "stop_bridge", lambda: True)

    cli = CliRunner()
    start_res = cli.invoke(main, ["bridge", "start"])
    assert start_res.exit_code == 0
    assert "41977" in start_res.output

    status_res = cli.invoke(main, ["bridge", "status"])
    assert status_res.exit_code == 0
    assert "running" in status_res.output
    assert "1234" in status_res.output

    stop_res = cli.invoke(main, ["bridge", "stop"])
    assert stop_res.exit_code == 0
    assert "stopped" in stop_res.output.lower()


def test_challenge_start_ensures_bridge_running(tmp_path, monkeypatch):
    chal_dir = tmp_path / "chal"
    chal_dir.mkdir()
    (chal_dir / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")

    monkeypatch.setattr(
        api,
        "start_instance",
        lambda cid: {
            "status": "running",
            "challenge": {"slug": cid, "repository": "ElRetrillo/retos_ctf", "path": "web/sqli-001"},
        },
    )
    monkeypatch.setattr("eclipsec_cli.cli.download_challenge", lambda repo, path, slug: chal_dir)
    monkeypatch.setattr("eclipsec_cli.cli.up", lambda d: None)
    monkeypatch.setattr("eclipsec_cli.cli.target_port", lambda d: 8080)

    called = []
    monkeypatch.setattr(bridge, "ensure_bridge_running", lambda: called.append(True) or True)

    res = CliRunner().invoke(main, ["challenge", "start", "web-sqli-001"])
    assert res.exit_code == 0, res.output
    assert called == [True]


def test_runner_supports_compose_yaml_and_docker_compose_yml(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda cmd: "/usr/bin/docker" if cmd == "docker" else None)
    calls = []

    def fake_run(cmd, cwd=None):
        calls.append((cmd, cwd))
        return MagicMock(returncode=0)

    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    dir_a = tmp_path / "a"
    dir_a.mkdir()
    (dir_a / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    runner.up(dir_a)
    runner.down(dir_a)

    dir_b = tmp_path / "b"
    dir_b.mkdir()
    (dir_b / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    runner.up(dir_b)
    runner.down(dir_b)

    assert calls[0][0] == ["/usr/bin/docker", "compose", "-f", str(dir_a / "compose.yaml"), "up", "--build", "-d"]
    assert calls[1][0] == ["/usr/bin/docker", "compose", "-f", str(dir_a / "compose.yaml"), "down"]
    assert calls[2][0] == ["/usr/bin/docker", "compose", "-f", str(dir_b / "docker-compose.yml"), "up", "--build", "-d"]
    assert calls[3][0] == ["/usr/bin/docker", "compose", "-f", str(dir_b / "docker-compose.yml"), "down"]
