"""Thin HTTP client for the EclipSec backend REST API."""

from typing import Any, Dict, List, Optional
from urllib.parse import quote

import requests

from . import config

REQUEST_TIMEOUT_SECONDS = 30


class ApiError(Exception):
    """Raised when the backend returns a non-2xx response or network error."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class AuthError(ApiError):
    """Raised when the user is not authenticated or the token is invalid."""


def _url(path: str) -> str:
    return f"{config.get_api_url()}{path}"


def _encode_segment(value: str) -> str:
    return quote(value.strip(), safe="")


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
        detail: Optional[str] = None
        try:
            body = resp.json()
            if isinstance(body, dict):
                detail = body.get("detail") or body.get("message")
        except ValueError:
            detail = resp.text.strip() or None
        raise ApiError(detail or f"HTTP {resp.status_code}", status_code=resp.status_code)
    if resp.status_code == 204 or not resp.content:
        return {}
    return resp.json()


def _request(
    method: str,
    path: str,
    *,
    auth: bool = False,
    optional_auth: bool = False,
    params: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
) -> Any:
    use_auth = auth or (optional_auth and bool(config.get_token()))
    headers = _headers(auth=use_auth)
    try:
        resp = requests.request(
            method=method,
            url=_url(path),
            params=params,
            json=json_body,
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        raise ApiError(f"Request to backend failed: {exc}") from exc
    return _handle(resp)


def register(
    username: str,
    email: str,
    password: str,
    nationality: str = "CL",
) -> Dict[str, Any]:
    """POST /api/v1/auth/register -> UserProfile."""
    return _request(
        "POST",
        "/api/v1/auth/register",
        json_body={
            "username": username,
            "email": email,
            "password": password,
            "nationality": nationality,
        },
    )


def login(username_or_email: str, password: str) -> Dict[str, Any]:
    """POST /api/v1/auth/login -> {access_token, token_type, user}."""
    return _request(
        "POST",
        "/api/v1/auth/login",
        json_body={"username_or_email": username_or_email, "password": password},
    )


def logout() -> Dict[str, Any]:
    """POST /api/v1/auth/logout -> revoke active JWT on backend."""
    return _request("POST", "/api/v1/auth/logout", auth=True)


def me() -> Dict[str, Any]:
    """GET /api/v1/auth/me -> current user profile."""
    return _request("GET", "/api/v1/auth/me", auth=True)


def list_challenges(
    category: Optional[str] = None,
    difficulty: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """GET /api/v1/challenges -> public challenge list without flags."""
    params: Dict[str, str] = {}
    if category:
        params["category"] = category
    if difficulty:
        params["difficulty"] = difficulty
    return _request("GET", "/api/v1/challenges", optional_auth=True, params=params)


def get_challenge(challenge_id: str) -> Dict[str, Any]:
    """GET /api/v1/challenges/{id|slug} -> public challenge detail."""
    encoded = _encode_segment(challenge_id)
    return _request("GET", f"/api/v1/challenges/{encoded}", optional_auth=True)


def start_instance(challenge_id: str) -> Dict[str, Any]:
    """POST /api/v1/challenges/{id|slug}/start -> instance + download metadata."""
    encoded = _encode_segment(challenge_id)
    return _request("POST", f"/api/v1/challenges/{encoded}/start", auth=True)


def stop_instance(challenge_id: str) -> Dict[str, Any]:
    """POST /api/v1/challenges/{id|slug}/stop -> stopped instance."""
    encoded = _encode_segment(challenge_id)
    return _request("POST", f"/api/v1/challenges/{encoded}/stop", auth=True)


def submit_flag(challenge_id: str, flag: str) -> Dict[str, Any]:
    """POST /api/v1/challenges/{id|slug}/submit -> validation result."""
    encoded = _encode_segment(challenge_id)
    return _request(
        "POST",
        f"/api/v1/challenges/{encoded}/submit",
        auth=True,
        json_body={"flag": flag},
    )


def get_leaderboard(limit: int = 20) -> Dict[str, Any]:
    """GET /api/v1/leaderboard -> global rankings."""
    return _request("GET", "/api/v1/leaderboard", params={"limit": str(limit)})
