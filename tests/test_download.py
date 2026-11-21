import io
import tarfile
import time
from pathlib import Path
from typing import Dict

import pytest

from eclipsec_cli import config, download, runner


def _make_repo_tarball(root_name: str, files: Dict[str, str]) -> bytes:
    """Build an in-memory .tar.gz mimicking a GitHub codeload archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name=root_name)
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
        for rel, content in files.items():
            data = content.encode("utf-8")
            ti = tarfile.TarInfo(name=f"{root_name}/{rel}")
            ti.size = len(data)
            ti.mtime = int(time.time())
            tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class _FakeResp:
    def __init__(self, content: bytes, status: int = 200) -> None:
        self.content = content
        self.status_code = status
        self.ok = status < 400

    def raise_for_status(self) -> None:
        if not self.ok:
            raise AssertionError("http error")


@pytest.fixture(autouse=True)
def isolated_dirs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ECLIPSEC_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ECLIPSEC_DATA_DIR", str(tmp_path / "data"))
    yield


def test_download_extracts_requested_subdir(monkeypatch: pytest.MonkeyPatch) -> None:
    tarball = _make_repo_tarball(
        "retos_ctf-main",
        {
            "web/sqli-001/eclipsec.yaml": "id: web-sqli-001\n",
            "web/sqli-001/compose.yaml": "services: {}\n",
            "web/sqli-001/src/app.py": "print('x')\n",
            "crypto/other/README.md": "ignore me\n",
        },
    )
    monkeypatch.setattr(download.requests, "get", lambda url, timeout=60: _FakeResp(tarball))

    dest = download.download_challenge("example-org/retos_ctf", "web/sqli-001", "web-sqli-001")

    assert (dest / "eclipsec.yaml").exists()
    assert (dest / "compose.yaml").exists()
    assert (dest / "src" / "app.py").exists()
    assert not (dest / "README.md").exists()


def test_download_rejects_path_traversal(monkeypatch: pytest.MonkeyPatch) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        root = tarfile.TarInfo("retos_ctf-main")
        root.type = tarfile.DIRTYPE
        tar.addfile(root)
        evil = b"pwned"
        ti = tarfile.TarInfo("retos_ctf-main/web/sqli-001/../../../../etc/evil")
        ti.size = len(evil)
        tar.addfile(ti, io.BytesIO(evil))
    monkeypatch.setattr(download.requests, "get", lambda url, timeout=60: _FakeResp(buf.getvalue()))

    with pytest.raises(download.DownloadError):
        download.download_challenge("example-org/retos_ctf", "web/sqli-001", "web-sqli-001")


def test_download_rejects_symlinks_and_hardlinks(monkeypatch: pytest.MonkeyPatch) -> None:
    for entry_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            root = tarfile.TarInfo("retos_ctf-main")
            root.type = tarfile.DIRTYPE
            tar.addfile(root)
            link_info = tarfile.TarInfo("retos_ctf-main/web/sqli-001/secret_link")
            link_info.type = entry_type
            link_info.linkname = "/etc/passwd"
            tar.addfile(link_info)

        monkeypatch.setattr(download.requests, "get", lambda url, timeout=60: _FakeResp(buf.getvalue()))
        with pytest.raises(download.DownloadError, match="Unsupported special entry"):
            download.download_challenge("example-org/retos_ctf", "web/sqli-001", "web-sqli-001")


def test_download_rejects_unsafe_slug_and_repository() -> None:
    with pytest.raises(download.DownloadError, match="slug"):
        download.download_challenge("example-org/retos_ctf", "web/sqli-001", "../escape")

    with pytest.raises(download.DownloadError, match="repository"):
        download.download_challenge("https://evil.example.com/a/b", "web/sqli-001", "web-001")

    with pytest.raises(download.DownloadError, match="subpath"):
        download.download_challenge("example-org/retos_ctf", "web/../secret", "web-001")


def test_download_missing_path_and_empty_archive_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    tarball = _make_repo_tarball("retos_ctf-main", {"web/other/x": "y"})
    monkeypatch.setattr(download.requests, "get", lambda url, timeout=60: _FakeResp(tarball))
    with pytest.raises(download.DownloadError):
        download.download_challenge("example-org/retos_ctf", "web/sqli-001", "web-sqli-001")

    empty_buf = io.BytesIO()
    with tarfile.open(fileobj=empty_buf, mode="w:gz"):
        pass
    monkeypatch.setattr(download.requests, "get", lambda url, timeout=60: _FakeResp(empty_buf.getvalue()))
    with pytest.raises(download.DownloadError, match="empty"):
        download.download_challenge("example-org/retos_ctf", "web/sqli-001", "web-sqli-001")


def test_manifest_port_parsing_and_validation(tmp_path: Path) -> None:
    (tmp_path / "eclipsec.yaml").write_text(
        "id: web-sqli-001\ntarget:\n  type: http\n  port: 8080\n",
        encoding="utf-8",
    )
    assert runner.target_port(tmp_path) == 8080

    (tmp_path / "eclipsec.yaml").write_text(
        "target:\n  port: 70000\n",
        encoding="utf-8",
    )
    assert runner.target_port(tmp_path) is None

    (tmp_path / "eclipsec.yaml").write_text(
        "target:\n  port: true\n",
        encoding="utf-8",
    )
    assert runner.target_port(tmp_path) is None


def test_manifest_missing_is_none(tmp_path: Path) -> None:
    assert runner.target_port(tmp_path) is None


def test_has_compose_file_variants(tmp_path: Path) -> None:
    assert runner.has_compose_file(tmp_path) is False
    compose = tmp_path / "compose.yml"
    compose.write_text("services: {}\n", encoding="utf-8")
    assert runner.has_compose_file(tmp_path) is True
