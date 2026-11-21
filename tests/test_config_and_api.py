from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from eclipsec_cli import api, config


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ECLIPSEC_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ECLIPSEC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("ECLIPSEC_API_URL", raising=False)
    monkeypatch.delenv("ECLIPSEC_TOKEN", raising=False)
    yield


def test_config_url_validation_and_utf8_storage() -> None:
    assert config.get_api_url() == "http://localhost:8000"

    saved = config.set_api_url("https://api.ctf-academia.example.com/")
    assert saved == "https://api.ctf-academia.example.com"
    assert config.get_api_url() == "https://api.ctf-academia.example.com"

    with pytest.raises(ValueError, match="http:// or https://"):
        config.set_api_url("ftp://files.example.com")

    with pytest.raises(ValueError, match="embedded username or password"):
        config.set_api_url("https://user:pass@api.example.com")

    config.save_credentials("jwt-token-utf8", "operador_ucn_áéí")
    assert config.get_token() == "jwt-token-utf8"
    assert config.get_username() == "operador_ucn_áéí"

    config.clear_credentials()
    assert config.get_token() is None
    assert config.get_username() is None


class _MockResponse:
    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self.ok = 200 <= status_code < 400
        self._payload = payload
        self.text = text
        self.content = b"" if payload is None and not text else b"data"

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("No JSON")
        return self._payload


def test_api_endpoints_and_error_handling(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[Tuple[str, str, Any, Any, Dict[str, str], int]] = []

    def fake_request(
        method: str,
        url: str,
        params: Any = None,
        json: Any = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: int = 30,
    ) -> _MockResponse:
        calls.append((method, url, params, json, headers or {}, timeout))
        if url.endswith("/api/v1/auth/register"):
            return _MockResponse(201, {"username": "alice"})
        if url.endswith("/api/v1/auth/login"):
            return _MockResponse(200, {"access_token": "tok-1", "user": {"username": "alice"}})
        if url.endswith("/api/v1/auth/logout"):
            return _MockResponse(200, {"authenticated": False, "message": "Session closed."})
        if url.endswith("/api/v1/challenges"):
            return _MockResponse(200, [{"slug": "web-001", "title": "Test"}])
        if url.endswith("/api/v1/leaderboard"):
            return _MockResponse(200, {"total_players": 1, "leaderboard": [{"username": "alice", "score": 100}]})
        if url.endswith("/submit"):
            return _MockResponse(200, {"is_correct": True, "points_awarded": 100, "new_total_score": 100})
        return _MockResponse(401, {"detail": "Unauthorized"})

    monkeypatch.setattr(api.requests, "request", fake_request)

    reg = api.register("alice", "alice@example.com", "StrongPass123", "CL")
    assert reg["username"] == "alice"

    logged = api.login("alice", "StrongPass123")
    assert logged["access_token"] == "tok-1"

    config.save_credentials("tok-1", "alice")
    challenges = api.list_challenges(category="web", difficulty="EASY")
    assert challenges[0]["slug"] == "web-001"
    assert calls[-1][4]["Authorization"] == "Bearer tok-1"

    lb = api.get_leaderboard(limit=10)
    assert lb["total_players"] == 1

    submit_res = api.submit_flag("web-001", "EclipSec{demo}")
    assert submit_res["is_correct"] is True

    logout_res = api.logout()
    assert logout_res["authenticated"] is False

    with pytest.raises(api.AuthError):
        api.me()
