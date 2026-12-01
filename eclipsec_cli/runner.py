"""Run a downloaded challenge locally with Docker Compose.

The container always runs on the participant's own machine. This module shells
out to `docker compose`; it never talks to a remote Docker daemon.
"""

import shutil
import subprocess
from pathlib import Path
from typing import Optional

import yaml


COMPOSE_FILENAMES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
)


class DockerError(Exception):
    pass


def find_compose_file(challenge_dir: Path) -> Optional[Path]:
    """Return the first Compose file found in *challenge_dir*, or None."""
    for name in COMPOSE_FILENAMES:
        candidate = challenge_dir / name
        if candidate.is_file():
            return candidate
    return None


def _compose_base(challenge_dir: Path):
    docker = shutil.which("docker")
    if docker:
        return [docker, "compose"], challenge_dir
    legacy = shutil.which("docker-compose")
    if legacy:
        return [legacy], challenge_dir
    raise DockerError("Docker is not installed or not on PATH. Install Docker to run challenges.")


def read_manifest(challenge_dir: Path) -> dict:
    manifest = challenge_dir / "eclipsec.yaml"
    if not manifest.exists():
        return {}
    try:
        return yaml.safe_load(manifest.read_text()) or {}
    except yaml.YAMLError:
        return {}


def target_port(challenge_dir: Path) -> Optional[int]:
    data = read_manifest(challenge_dir)
    target = data.get("target") or {}
    port = target.get("port")
    try:
        return int(port) if port is not None else None
    except (TypeError, ValueError):
        return None


def up(challenge_dir: Path) -> None:
    compose_file = find_compose_file(challenge_dir)
    if not compose_file:
        raise DockerError("No compose.yaml or docker-compose.yml found in challenge directory.")
    cmd, cwd = _compose_base(challenge_dir)
    proc = subprocess.run(cmd + ["-f", str(compose_file), "up", "--build", "-d"], cwd=str(cwd))
    if proc.returncode != 0:
        raise DockerError("`docker compose up` failed. Is the Docker daemon running?")


def down(challenge_dir: Path) -> None:
    compose_file = find_compose_file(challenge_dir)
    cmd, cwd = _compose_base(challenge_dir)
    args = ["-f", str(compose_file), "down"] if compose_file else ["down"]
    proc = subprocess.run(cmd + args, cwd=str(cwd))
    if proc.returncode != 0:
        raise DockerError("`docker compose down` failed.")
