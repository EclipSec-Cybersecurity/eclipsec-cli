"""Configuration and credential storage for the EclipSec CLI.

- Config (API URL) lives in ~/.config/eclipsec/config.json (XDG-aware).
- Credentials (JWT token) live in ~/.config/eclipsec/credentials.json, 0600.
- Downloaded challenges live in ~/.local/share/eclipsec/challenges/<slug>/.
Every path can be overridden with environment variables so the CLI is testable
and never hardcodes secrets.
"""

import json
import os
import stat
from pathlib import Path
from typing import Optional

# Default backend (EclipSec API on Railway). Override with ECLIPSEC_API_URL.
DEFAULT_API_URL = "https://academiahackingucncqbo-production-23e2.up.railway.app"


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
    d = data_dir() / "challenges"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _config_file() -> Path:
    return config_dir() / "config.json"


def _credentials_file() -> Path:
    return config_dir() / "credentials.json"


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _write_json(path: Path, data: dict, secret: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))
    if secret:
        try:
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600
        except OSError:
            pass


def get_api_url() -> str:
    env = os.environ.get("ECLIPSEC_API_URL")
    if env:
        return env.rstrip("/")
    cfg = _read_json(_config_file())
    return str(cfg.get("api_url", DEFAULT_API_URL)).rstrip("/")


def set_api_url(url: str) -> None:
    cfg = _read_json(_config_file())
    cfg["api_url"] = url.rstrip("/")
    _write_json(_config_file(), cfg)


def save_credentials(token: str, username: Optional[str]) -> None:
    _write_json(_credentials_file(), {"token": token, "username": username}, secret=True)


def get_token() -> Optional[str]:
    env = os.environ.get("ECLIPSEC_TOKEN")
    if env:
        return env
    return _read_json(_credentials_file()).get("token")


def get_username() -> Optional[str]:
    return _read_json(_credentials_file()).get("username")


def clear_credentials() -> None:
    try:
        _credentials_file().unlink()
    except FileNotFoundError:
        pass
