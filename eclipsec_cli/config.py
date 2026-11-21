"""Configuration and credential storage for the EclipSec CLI."""

import json
import os
import stat
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

DEFAULT_API_URL = "http://localhost:8000"


def _xdg(env_var: str, default_subpath: str) -> Path:
    base = os.environ.get(env_var)
    if base:
        return Path(base)
    return Path.home() / default_subpath


def config_dir() -> Path:
    override = os.environ.get("ECLIPSEC_CONFIG_DIR")
    if override:
        return Path(override)
    return _xdg("XDG_CONFIG_HOME", ".config") / "eclipsec"


def data_dir() -> Path:
    override = os.environ.get("ECLIPSEC_DATA_DIR")
    if override:
        return Path(override)
    return _xdg("XDG_DATA_HOME", ".local/share") / "eclipsec"


def challenges_dir() -> Path:
    directory = data_dir() / "challenges"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _config_file() -> Path:
    return config_dir() / "config.json"


def _credentials_file() -> Path:
    return config_dir() / "credentials.json"


def validate_api_url(url: str) -> str:
    """Validate that the configured backend URL uses http(s) without embedded credentials."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("API URL must start with http:// or https:// and include a valid host.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("API URL must not contain embedded username or password.")
    return cleaned.rstrip("/")


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def _write_json(path: Path, data: Dict[str, Any], secret: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if secret:
        try:
            path.parent.chmod(stat.S_IRWXU)
        except OSError:
            pass

    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if secret:
        try:
            tmp_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    os.replace(tmp_path, path)


def get_api_url() -> str:
    env = os.environ.get("ECLIPSEC_API_URL")
    if env:
        return validate_api_url(env)
    cfg = _read_json(_config_file())
    raw_url = str(cfg.get("api_url") or DEFAULT_API_URL)
    return validate_api_url(raw_url)


def set_api_url(url: str) -> str:
    clean_url = validate_api_url(url)
    cfg = _read_json(_config_file())
    cfg["api_url"] = clean_url
    _write_json(_config_file(), cfg)
    return clean_url


def save_credentials(token: str, username: Optional[str]) -> None:
    _write_json(_credentials_file(), {"token": token, "username": username}, secret=True)


def get_token() -> Optional[str]:
    env = os.environ.get("ECLIPSEC_TOKEN")
    if env:
        return env
    token = _read_json(_credentials_file()).get("token")
    return token if isinstance(token, str) and token else None


def get_username() -> Optional[str]:
    username = _read_json(_credentials_file()).get("username")
    return username if isinstance(username, str) and username else None


def clear_credentials() -> None:
    try:
        _credentials_file().unlink()
    except FileNotFoundError:
        pass
