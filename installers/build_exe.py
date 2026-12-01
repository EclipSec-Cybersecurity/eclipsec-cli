"""Build a standalone single-file eclipsec executable using PyInstaller."""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys


REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = REPO_ROOT / "build"
DIST_DIR = REPO_ROOT / "dist"


def build_executable(name: str = "eclipsec", dist_dir: Path = DIST_DIR) -> Path:
    """Invoke PyInstaller (`--onefile --name eclipsec`) and return output path."""
    if shutil.which("pyinstaller") is None:
        try:
            import PyInstaller  # noqa: F401
        except ImportError as exc:
            raise SystemExit(
                "PyInstaller is not installed. Run `pip install pyinstaller` first."
            ) from exc

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    dist_dir.mkdir(parents=True, exist_ok=True)

    # Use a non-relative entrypoint wrapper so PyInstaller does not execute
    # eclipsec_cli/cli.py as __main__ with broken relative imports.
    entrypoint = BUILD_DIR / "pyinstaller_entry.py"
    entrypoint.write_text(
        "from eclipsec_cli.cli import main\n\nif __name__ == '__main__':\n    main()\n",
        encoding="utf-8",
    )

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        name,
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(BUILD_DIR / "pyinstaller"),
        "--specpath",
        str(BUILD_DIR),
        "--hidden-import",
        "eclipsec_cli.bridge",
        str(entrypoint),
    ]
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT))
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)

    suffix = ".exe" if sys.platform.startswith("win") else ""
    out_path = dist_dir / f"{name}{suffix}"
    if not out_path.is_file():
        raise SystemExit(f"Expected PyInstaller output not found: {out_path}")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build standalone eclipsec binary with PyInstaller.")
    parser.add_argument("--name", default="eclipsec", help="Output binary base name (default: eclipsec).")
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=DIST_DIR,
        help="Destination directory for the built executable (default: ./dist).",
    )
    args = parser.parse_args()
    out = build_executable(name=args.name, dist_dir=args.dist_dir)
    print(f"Built standalone executable: {out}")


if __name__ == "__main__":
    main()
