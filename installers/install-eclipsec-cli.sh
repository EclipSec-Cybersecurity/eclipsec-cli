#!/usr/bin/env bash
set -euo pipefail

echo "=== EclipSec CLI Installer (Linux / macOS) ==="

REPO_GIT_URL="git+https://github.com/EclipSec-Cybersecurity/eclipsec-cli.git"
REPO_ZIP_URL="https://github.com/EclipSec-Cybersecurity/eclipsec-cli/archive/refs/heads/main.zip"
VENV_DIR="${HOME}/.local/share/eclipsec/cli-venv"
BIN_DIR="${HOME}/.local/bin"
WRAPPER="${BIN_DIR}/eclipsec"
# Optional Base64-encoded eclipsec-link.json injected automatically by eclipsec.cl when logged in
ECLIPSEC_LINK_B64=""

# 1. Check Python 3.9+
if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 is required and was not found on PATH." >&2
    exit 1
fi

if ! python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)"; then
    echo "[ERROR] Python 3.9 or newer is required (found: $(python3 --version))." >&2
    exit 1
fi
echo "[OK] $(python3 --version)"

# 2. Check Docker
if command -v docker >/dev/null 2>&1; then
    echo "[OK] Docker found: $(command -v docker)"
    if ! docker compose version >/dev/null 2>&1 && ! command -v docker-compose >/dev/null 2>&1; then
        echo "[WARN] Docker Compose plugin not detected. Install docker-compose-plugin to run local challenges."
    fi
else
    echo "[WARN] Docker not found on PATH. Install Docker to run local challenges."
fi

# 3. Create or update virtual environment
mkdir -p "$(dirname "${VENV_DIR}")"
if [ ! -x "${VENV_DIR}/bin/python" ]; then
    echo "[INFO] Creating virtual environment at ${VENV_DIR} ..."
    python3 -m venv "${VENV_DIR}"
else
    echo "[INFO] Updating existing virtual environment at ${VENV_DIR} ..."
fi

"${VENV_DIR}/bin/python" -m pip install --upgrade pip >/dev/null

# 4. Install eclipsec-cli
if command -v git >/dev/null 2>&1; then
    echo "[INFO] Installing eclipsec-cli from ${REPO_GIT_URL} ..."
    "${VENV_DIR}/bin/pip" install --upgrade "${REPO_GIT_URL}"
else
    echo "[WARN] git not found; installing eclipsec-cli from GitHub archive ..."
    "${VENV_DIR}/bin/pip" install --upgrade "${REPO_ZIP_URL}"
fi

# 5. Create executable wrapper in ~/.local/bin/eclipsec
mkdir -p "${BIN_DIR}"
cat > "${WRAPPER}" <<EOF
#!/usr/bin/env bash
exec "${VENV_DIR}/bin/eclipsec" "\$@"
EOF
chmod +x "${WRAPPER}"
echo "[OK] Installed wrapper at ${WRAPPER}"

case ":${PATH}:" in
    *":${BIN_DIR}:"*)
        echo "[OK] ${BIN_DIR} is already in PATH."
        ;;
    *)
        echo "[WARN] ${BIN_DIR} is not in your PATH. Add this to your shell profile:"
        echo "       export PATH=\"\${HOME}/.local/bin:\${PATH}\""
        ;;
esac

# 6. Auto-link embedded account credentials (or fallback to ~/Downloads/eclipsec-link*.json)
if [ -n "${ECLIPSEC_LINK_B64}" ]; then
    echo "[INFO] Authenticating EclipSec CLI with embedded account credentials ..."
    TMP_LINK="$(mktemp "${TMPDIR:-/tmp}/eclipsec-link-XXXXXX.json")"
    chmod 600 "${TMP_LINK}"
    trap 'rm -f "${TMP_LINK}"' EXIT
    TMP_LINK="${TMP_LINK}" ECLIPSEC_LINK_B64="${ECLIPSEC_LINK_B64}" "${VENV_DIR}/bin/python" -c "import base64, os, pathlib; pathlib.Path(os.environ['TMP_LINK']).write_bytes(base64.b64decode(os.environ['ECLIPSEC_LINK_B64']))"
    "${WRAPPER}" auth link "${TMP_LINK}"
    rm -f "${TMP_LINK}"
else
    shopt -s nullglob
    link_matches=("${HOME}/Downloads"/eclipsec-link*.json "${HOME}/Descargas"/eclipsec-link*.json)
    shopt -u nullglob

    if [ ${#link_matches[@]} -gt 0 ]; then
        echo "[INFO] Found link file in Downloads/Descargas. Linking account ..."
        "${WRAPPER}" auth link
    else
        echo "[INFO] Run 'eclipsec auth login' or 'eclipsec auth link' to authenticate."
    fi
fi

echo "=== Installation complete ==="
