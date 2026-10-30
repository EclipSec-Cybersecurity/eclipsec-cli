"""Download a challenge directory from a public GitHub repository.

The `repository` ("owner/repo") and `path` come from the backend's start
response, never from user input, so the challenge source is always fetched from
the registry the platform controls. We still sanitize the path defensively and
only extract the requested subdirectory.
"""

import io
import shutil
import tarfile
from pathlib import Path
from typing import List, Optional

import requests

from . import config

CANDIDATE_BRANCHES = ("main", "master")


class DownloadError(Exception):
    pass


def _codeload_url(repository: str, branch: str) -> str:
    return f"https://codeload.github.com/{repository}/tar.gz/refs/heads/{branch}"


def _safe_members(tar: tarfile.TarFile, subdir_prefix: str, strip: str) -> List[tarfile.TarInfo]:
    """Yield members under subdir_prefix, rebased, rejecting path traversal."""
    members = []
    for m in tar.getmembers():
        if not m.name.startswith(subdir_prefix):
            continue
        rel = m.name[len(strip):].lstrip("/")
        if not rel:
            continue
        # Reject absolute paths and traversal
        if rel.startswith("/") or ".." in Path(rel).parts:
            raise DownloadError(f"Unsafe path in archive: {m.name}")
        m.name = rel
        members.append(m)
    return members


def download_challenge(repository: str, path: str, slug: str, branch: Optional[str] = None) -> Path:
    """Download <repository>/<path> into the local challenges dir and return it.

    Re-downloads cleanly each time so a challenge update is always picked up.
    """
    if not repository or not path:
        raise DownloadError("Challenge is missing repository/path metadata; cannot download.")

    path = path.strip("/")
    branches = [branch] if branch else list(CANDIDATE_BRANCHES)

    archive_bytes = None
    last_err = None
    for br in branches:
        try:
            resp = requests.get(_codeload_url(repository, br), timeout=60)
            if resp.status_code == 404:
                last_err = f"branch '{br}' not found"
                continue
            resp.raise_for_status()
            archive_bytes = resp.content
            break
        except requests.RequestException as e:  # pragma: no cover - network error path
            last_err = str(e)
    if archive_bytes is None:
        raise DownloadError(f"Could not download {repository}: {last_err}")

    dest = config.challenges_dir() / slug
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)

    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
        # Archive root is "<repo>-<branch>/"; the challenge is under "<root>/<path>/"
        root = tar.getmembers()[0].name.split("/")[0]
        subdir_prefix = f"{root}/{path}/"
        members = _safe_members(tar, subdir_prefix, strip=subdir_prefix)
        if not members:
            shutil.rmtree(dest, ignore_errors=True)
            raise DownloadError(f"Path '{path}' not found in {repository}.")
        tar.extractall(dest, members=members)

    return dest
