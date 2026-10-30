import io
import os
import tarfile
import time
from pathlib import Path

import pytest

from eclipsec_cli import config, download, runner


def _make_repo_tarball(root_name: str, files: dict) -> bytes:
    """Build an in-memory .tar.gz mimicking a GitHub codeload archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        # top-level root dir entry
        info = tarfile.TarInfo(name=root_name)
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
        for rel, content in files.items():
            data = content.encode()
            ti = tarfile.TarInfo(name=f"{root_name}/{rel}")
            ti.size = len(data)
            ti.mtime = int(time.time())
            tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class _FakeResp:
    def __init__(self, content, status=200):
        self.content = content
        self.status_code = status
        self.ok = status < 400

    def raise_for_status(self):
        if not self.ok:
            raise AssertionError("http error")


@pytest.fixture(autouse=True)
def isolated_dirs(tmp_path, monkeypatch):
    monkeypatch.setenv("ECLIPSEC_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ECLIPSEC_DATA_DIR", str(tmp_path / "data"))
    yield


def test_download_extracts_requested_subdir(monkeypatch):
    tarball = _make_repo_tarball(
        "retos_ctf-main",
        {
            "web/sqli-001/eclipsec.yaml": "id: web-sqli-001\n",
            "web/sqli-001/compose.yaml": "services: {}\n",
            "web/sqli-001/src/app.py": "print('x')\n",
            "crypto/other/README.md": "ignore me\n",  # different challenge, must be skipped
        },
    )
    monkeypatch.setattr(download.requests, "get", lambda url, timeout=60: _FakeResp(tarball))

    dest = download.download_challenge("ElRetrillo/retos_ctf", "web/sqli-001", "web-sqli-001")

    assert (dest / "eclipsec.yaml").exists()
    assert (dest / "compose.yaml").exists()
    assert (dest / "src" / "app.py").exists()
    # The unrelated challenge must not be extracted
    assert not (dest / "README.md").exists()


def test_download_rejects_path_traversal(monkeypatch):
    # Craft an archive whose member tries to escape the destination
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
        download.download_challenge("ElRetrillo/retos_ctf", "web/sqli-001", "web-sqli-001")


def test_download_missing_path_errors(monkeypatch):
    tarball = _make_repo_tarball("retos_ctf-main", {"web/other/x": "y"})
    monkeypatch.setattr(download.requests, "get", lambda url, timeout=60: _FakeResp(tarball))
    with pytest.raises(download.DownloadError):
        download.download_challenge("ElRetrillo/retos_ctf", "web/sqli-001", "web-sqli-001")


def test_manifest_port_parsing(tmp_path):
    (tmp_path / "eclipsec.yaml").write_text(
        "id: web-sqli-001\ntarget:\n  type: http\n  port: 8080\n"
    )
    assert runner.target_port(tmp_path) == 8080


def test_manifest_missing_is_none(tmp_path):
    assert runner.target_port(tmp_path) is None
