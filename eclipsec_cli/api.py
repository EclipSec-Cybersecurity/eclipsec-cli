"""Thin HTTP client for the EclipSec backend REST API.

All platform logic (scoring, flag validation, instance lifecycle) lives in the
backend. The CLI only calls these endpoints and never talks to the database or
GitHub tokens directly.
"""

from typing import Any, Dict, List, Optional

import requests

from . import config


class ApiError(Exception):
    """Raised when the backend returns a non-2xx response."""

    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class AuthError(ApiError):
    """Raised when the user is not authenticated or the token is invalid."""


def _url(path: str) -> str:
    return f"{config.get_api_url()}{path}"


def _headers(auth: bool = False) -> Dict[str, str]:
    headers = {"Accept": "application/json"}
    if auth:
        token = config.get_token()
        if not token:
            raise AuthError("Not logged in. Run `eclipsec auth login` first.")
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _handle(resp: requests.Response) -> Any:
    if resp.status_code == 401:
        raise AuthError("Authentication failed or token expired. Run `eclipsec auth login`.")
    if not resp.ok:
        detail = None
        try:
            body = resp.json()
            detail = body.get("detail") or body.get("message")
        except ValueError:
            detail = resp.text.strip() or None
        raise ApiError(detail or f"HTTP {resp.status_code}", status_code=resp.status_code)
    if resp.status_code == 204 or not resp.content:
        return {}
    return resp.json()


def login(username_or_email: str, password: str) -> Dict[str, Any]:
    """POST /api/v1/auth/login -> {access_token, token_type, user} or {mfa_required, mfa_token}."""
    resp = requests.post(
        _url("/api/v1/auth/login"),
        json={"username_or_email": username_or_email, "password": password},
        headers=_headers(),
        timeout=30,
    )
    return _handle(resp)


def verify_mfa(mfa_token: str, code: str) -> Dict[str, Any]:
    """POST /api/v1/auth/mfa/verify -> {access_token, token_type, user}."""
    resp = requests.post(
        _url("/api/v1/auth/mfa/verify"),
        json={"mfa_token": mfa_token, "code": code},
        headers=_headers(),
        timeout=30,
    )
    return _handle(resp)


def me() -> Dict[str, Any]:
    """GET /api/v1/auth/me -> current user profile."""
    resp = requests.get(_url("/api/v1/auth/me"), headers=_headers(auth=True), timeout=30)
    return _handle(resp)


def list_challenges(category: Optional[str] = None, difficulty: Optional[str] = None) -> List[Dict[str, Any]]:
    """GET /api/v1/challenges -> public challenge list (no flags)."""
    params = {}
    if category:
        params["category"] = category
    if difficulty:
        params["difficulty"] = difficulty
    # Auth is optional; include it when present so is_solved is populated.
    headers = _headers(auth=bool(config.get_token()))
    resp = requests.get(_url("/api/v1/challenges"), params=params, headers=headers, timeout=30)
    return _handle(resp)


def get_challenge(challenge_id: str) -> Dict[str, Any]:
    """GET /api/v1/challenges/{id|slug} -> public challenge detail."""
    headers = _headers(auth=bool(config.get_token()))
    resp = requests.get(_url(f"/api/v1/challenges/{challenge_id}"), headers=headers, timeout=30)
    return _handle(resp)


def start_instance(challenge_id: str) -> Dict[str, Any]:
    """POST /api/v1/challenges/{id|slug}/start -> instance + download metadata."""
    resp = requests.post(
        _url(f"/api/v1/challenges/{challenge_id}/start"), headers=_headers(auth=True), timeout=30
    )
    return _handle(resp)


def stop_instance(challenge_id: str) -> Dict[str, Any]:
    """POST /api/v1/challenges/{id|slug}/stop -> stopped instance."""
    resp = requests.post(
        _url(f"/api/v1/challenges/{challenge_id}/stop"), headers=_headers(auth=True), timeout=30
    )
    return _handle(resp)


def submit_flag(challenge_id: str, flag: str) -> Dict[str, Any]:
    """POST /api/v1/challenges/{id|slug}/submit -> validation result."""
    resp = requests.post(
        _url(f"/api/v1/challenges/{challenge_id}/submit"),
        json={"flag": flag},
        headers=_headers(auth=True),
        timeout=30,
    )
    return _handle(resp)
