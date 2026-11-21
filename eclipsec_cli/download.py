"""Download a challenge directory securely from a public GitHub repository."""

import io
import re
import shutil
import tarfile
from pathlib import Path
from typing import List, Optional

import requests

from . import config

CANDIDATE_BRANCHES = ("main", "master")
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024

_SLUG_RE = re.compile(r"^[a-zA-Z0-9_-]{2,64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


class DownloadError(Exception):
    """Raised when downloading or safely extracting a challenge fails."""


def validate_slug(slug: str) -> str:
    """Validate that a challenge slug is safe as a local directory name."""
    cleaned = (slug or "").strip()
    if not _SLUG_RE.fullmatch(cleaned):
        raise DownloadError(f"Invalid challenge slug: {slug!r}")
    return cleaned


def validate_repository(repository: str) -> str:
    """Validate owner/repo format for GitHub codeload downloads."""
    cleaned = (repository or "").strip().strip("/")
    if not _REPO_RE.fullmatch(cleaned) or ".." in cleaned:
        raise DownloadError(f"Invalid challenge repository: {repository!r}")
    return cleaned


def validate_subpath(path: str) -> str:
    """Validate and normalize a relative subdirectory inside a repository."""
    normalized = (path or "").replace("\\", "/").strip().strip("/")
    parts = [part for part in normalized.split("/") if part != ""]
    if not parts or any(part in (".", "..") for part in parts):
        raise DownloadError(f"Invalid challenge subpath: {path!r}")
    return "/".join(parts)


def validate_branch(branch: str) -> str:
    """Validate branch name used in codeload archive URL."""
    cleaned = (branch or "").strip()
    if (
        not cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
        or ".." in cleaned.split("/")
        or not _BRANCH_RE.fullmatch(cleaned)
    ):
        raise DownloadError(f"Invalid branch name: {branch!r}")
    return cleaned


def _codeload_url(repository: str, branch: str) -> str:
    return f"https://codeload.github.com/{repository}/tar.gz/refs/heads/{branch}"


def _safe_members(
    tar: tarfile.TarFile,
    subdir_prefix: str,
    strip: str,
    dest: Path,
) -> List[tarfile.TarInfo]:
    """Yield regular files/dirs under subdir_prefix, blocking traversal and special files."""
    dest_root = dest.resolve()
    members: List[tarfile.TarInfo] = []

    for member in tar.getmembers():
        if not member.name.startswith(subdir_prefix):
            continue
        rel = member.name[len(strip):].lstrip("/")
        if not rel:
            continue
        if not (member.isfile() or member.isdir()):
            raise DownloadError(f"Unsupported special entry or link in archive: {member.name}")

        rel_path = Path(rel)
        if rel.startswith("/") or any(part in (".", "..") for part in rel_path.parts):
            raise DownloadError(f"Unsafe path in archive: {member.name}")

        resolved_target = (dest_root / rel_path).resolve()
        if not resolved_target.is_relative_to(dest_root):
            raise DownloadError(f"Path escapes destination directory: {member.name}")

        member.name = rel
        member.mode = 0o755 if (member.isdir() or (member.mode & 0o111)) else 0o644
        members.append(member)

    return members


def _extract_members(tar: tarfile.TarFile, dest: Path, members: List[tarfile.TarInfo]) -> None:
    if hasattr(tarfile, "data_filter"):
        tar.extractall(dest, members=members, filter="data")
    else:
        tar.extractall(dest, members=members)


def download_challenge(
    repository: str,
    path: str,
    slug: str,
    branch: Optional[str] = None,
) -> Path:
    """Download <repository>/<path> safely into the local challenges directory."""
    clean_repo = validate_repository(repository)
    clean_path = validate_subpath(path)
    clean_slug = validate_slug(slug)
    branches = [validate_branch(branch)] if branch is not None else list(CANDIDATE_BRANCHES)

    archive_bytes: Optional[bytes] = None
    last_err: Optional[str] = None
    for br in branches:
        try:
            resp = requests.get(_codeload_url(clean_repo, br), timeout=60)
            if resp.status_code == 404:
                last_err = f"branch '{br}' not found"
                continue
            resp.raise_for_status()
            if len(resp.content) > MAX_ARCHIVE_BYTES:
                raise DownloadError("Downloaded archive exceeds maximum allowed size.")
            archive_bytes = resp.content
            break
        except requests.RequestException as exc:  # pragma: no cover - network error path
            last_err = str(exc)

    if archive_bytes is None:
        raise DownloadError(f"Could not download {clean_repo}: {last_err}")

    dest = config.challenges_dir() / clean_slug
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)

    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
            all_members = tar.getmembers()
            if not all_members:
                raise DownloadError("Downloaded archive is empty.")
            root = all_members[0].name.split("/")[0]
            subdir_prefix = f"{root}/{clean_path}/"
            members = _safe_members(tar, subdir_prefix, strip=subdir_prefix, dest=dest)
            if not members:
                raise DownloadError(f"Path '{clean_path}' not found in {clean_repo}.")
            _extract_members(tar, dest, members)
    except DownloadError:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except (tarfile.TarError, OSError) as exc:
        shutil.rmtree(dest, ignore_errors=True)
        raise DownloadError(f"Invalid archive for {clean_slug}: {exc}") from exc

    return dest
