"""Run a downloaded challenge locally with Docker Compose."""

import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

COMPOSE_FILENAMES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
)


class DockerError(Exception):
    """Raised when Docker is unavailable or a compose operation fails."""


def has_compose_file(challenge_dir: Path) -> bool:
    """Return True if challenge_dir contains a recognized Compose file."""
    return any((challenge_dir / filename).is_file() for filename in COMPOSE_FILENAMES)


def _compose_base(challenge_dir: Path) -> Tuple[List[str], Path]:
    docker = shutil.which("docker")
    if not docker:
        raise DockerError("Docker is not installed or not on PATH. Install Docker to run challenges.")
    return [docker, "compose"], challenge_dir


def read_manifest(challenge_dir: Path) -> Dict[str, Any]:
    """Read eclipsec.yaml from a downloaded challenge directory."""
    manifest = challenge_dir / "eclipsec.yaml"
    if not manifest.is_file():
        return {}
    try:
        data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (yaml.YAMLError, OSError):
        return {}


def target_port(challenge_dir: Path) -> Optional[int]:
    """Return validated port (1..65535) declared in eclipsec.yaml, or None."""
    data = read_manifest(challenge_dir)
    target = data.get("target")
    if not isinstance(target, dict):
        return None
    port = target.get("port")
    if port is None or isinstance(port, bool):
        return None
    try:
        parsed = int(port)
    except (TypeError, ValueError):
        return None
    return parsed if 1 <= parsed <= 65535 else None


def up(challenge_dir: Path) -> None:
    cmd, cwd = _compose_base(challenge_dir)
    proc = subprocess.run(cmd + ["up", "--build", "-d"], cwd=str(cwd))
    if proc.returncode != 0:
        raise DockerError("`docker compose up` failed. Is the Docker daemon running?")


def down(challenge_dir: Path) -> None:
    cmd, cwd = _compose_base(challenge_dir)
    proc = subprocess.run(cmd + ["down"], cwd=str(cwd))
    if proc.returncode != 0:
        raise DockerError("`docker compose down` failed.")
