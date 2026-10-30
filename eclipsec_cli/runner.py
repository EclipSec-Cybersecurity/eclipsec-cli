"""Run a downloaded challenge locally with Docker Compose.

The container always runs on the participant's own machine. This module shells
out to `docker compose`; it never talks to a remote Docker daemon.
"""

import shutil
import subprocess
from pathlib import Path
from typing import Optional

import yaml


class DockerError(Exception):
    pass


def _compose_base(challenge_dir: Path):
    docker = shutil.which("docker")
    if not docker:
        raise DockerError("Docker is not installed or not on PATH. Install Docker to run challenges.")
    # Prefer the compose plugin ("docker compose"); fall back to legacy binary.
    return [docker, "compose"], challenge_dir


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
    cmd, cwd = _compose_base(challenge_dir)
    proc = subprocess.run(cmd + ["up", "--build", "-d"], cwd=str(cwd))
    if proc.returncode != 0:
        raise DockerError("`docker compose up` failed. Is the Docker daemon running?")


def down(challenge_dir: Path) -> None:
    cmd, cwd = _compose_base(challenge_dir)
    proc = subprocess.run(cmd + ["down"], cwd=str(cwd))
    if proc.returncode != 0:
        raise DockerError("`docker compose down` failed.")
