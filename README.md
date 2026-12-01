# EclipSec CLI

Command-line client for the [EclipSec CTF](https://eclipsec.cl) platform.

Authenticate, browse challenges, and **run them locally** with Docker. Challenges
are downloaded on demand from the public challenge repository
([`ElRetrillo/retos_ctf`](https://github.com/ElRetrillo/retos_ctf)); flags are
validated by the EclipSec backend, which is the single source of truth for scoring.

The CLI never runs Docker on a remote host, never talks to the database, and
never needs a GitHub token — the challenge repo is public.

## Install

### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/EclipSec-Cybersecurity/eclipsec-cli/main/installers/install-eclipsec-cli.sh | bash
```

Installs into `~/.local/share/eclipsec/cli-venv`, creates `~/.local/bin/eclipsec`, and automatically runs `eclipsec auth link` if an `eclipsec-link*.json` file is present in `~/Downloads` or `~/Descargas`.

### Windows

Download and run [`installers/install-eclipsec-cli.bat`](installers/install-eclipsec-cli.bat). It creates `%LOCALAPPDATA%\EclipSec\cli-venv`, writes `%LOCALAPPDATA%\EclipSec\bin\eclipsec.bat`, adds `%LOCALAPPDATA%\EclipSec\bin` to your user `PATH`, and automatically runs `eclipsec auth link` if `%USERPROFILE%\Downloads\eclipsec-link*.json` exists.

### Standalone Binaries (`.exe` / Linux x64)

Prebuilt single-file executables (`eclipsec-windows-x64.exe` and `eclipsec-linux-x64`) are built with PyInstaller via [`.github/workflows/release-cli.yml`](.github/workflows/release-cli.yml) and attached to GitHub Releases. You can also build one locally:

```bash
pip install -e . pyinstaller
python installers/build_exe.py
```

### From source (pip / editable)

```bash
pip install -e .          # from this directory
# or, once published:
# pipx install eclipsec-cli
```

Requires Python 3.9+ (for source/installer installs) and Docker (with Compose) to run local challenges.

## Configure

```bash
eclipsec config set-url https://academiahackingucncqbo-production-23e2.up.railway.app
eclipsec config show
```

The API URL can also be set with `ECLIPSEC_API_URL`. By default the CLI targets
the production backend.

## Usage

```bash
# Authenticate (token stored in ~/.config/eclipsec/credentials.json, mode 0600)
eclipsec auth login            # prompts for username/email, password, and MFA code if enabled
eclipsec auth link             # consumes newest eclipsec-link*.json in ./, Downloads, or Descargas
eclipsec auth link path/to/eclipsec-link.json --no-start
eclipsec auth whoami
eclipsec auth logout

# Browse
eclipsec challenge list
eclipsec challenge list --category web --difficulty EASY
eclipsec challenge info web-sqli-001

# Run a local challenge end to end (also starts the local validation bridge)
eclipsec challenge start web-sqli-001     # start instance -> download -> bridge -> docker compose up
#   -> Challenge running at http://localhost:8080
eclipsec challenge start web-sqli-001 --no-run   # download only

# Submit the flag you found
eclipsec challenge submit web-sqli-001 'EclipSec{...}'

# Tear down
eclipsec challenge stop web-sqli-001       # stop instance -> docker compose down

# Manage the local validation bridge manually
eclipsec bridge status
eclipsec bridge start          # background daemon (or --foreground)
eclipsec bridge stop
```

## Direct Account & Challenge Linking (`auth link`)

Download an `eclipsec-link*.json` file from the EclipSec web platform and run:

```bash
eclipsec auth link
```

- Automatically searches `./`, `~/Downloads`, `~/Descargas`, and `%USERPROFILE%/Downloads` for the newest `eclipsec-link*.json` when no path is given.
- Updates `api_url` (if present), stores your token with `0600` permissions, verifies the session via `/api/v1/auth/me`, and deletes the link file after consumption.
- Ensures the local validation bridge is running and, if `challenge_id` is included (unless `--no-start` is passed), automatically downloads and starts the challenge.

## Local Validation Bridge

`eclipsec challenge start <id>` and `eclipsec auth link` automatically ensure a local HTTP validation bridge is running on `0.0.0.0:41977` (configurable via `ECLIPSEC_BRIDGE_PORT`) so local challenge containers and web UIs can verify flags without ever accessing your JWT token:

- `GET /status` — returns `{ ok, version, authenticated, username, api_url }` (never exposes the JWT token).
- `POST /validate` — accepts `{ "challenge_id": "...", "flag": "..." }`, submits the flag to the backend API using your stored session, and returns `{ ok, is_correct, approved, message, points_awarded, new_total_score, username }`.
- Security: accepts requests **only** from loopback (`127.0.0.1`, `::1`) or private Docker bridge networks (`172.16.0.0/12`, `192.168.0.0/16`, `10.0.0.0/8`); all other client IPs receive `403 Forbidden`.

## How `start` works

1. `POST /api/v1/challenges/{id}/start` — the backend records your instance and
   returns the challenge's `repository` and `path`.
2. The CLI downloads that subdirectory from the public repo (GitHub codeload
   tarball, extracted safely — path traversal is rejected).
3. `ensure_bridge_running()` ensures the local validation bridge is listening on port `41977`.
4. `docker compose up --build -d` (supporting both `compose.yaml` and `docker-compose.yml`) runs the challenge on your machine, on the port declared in `eclipsec.yaml`.

Hosted challenges (those with a public `target_url` instead of a repository) are
reported by `start`/`info` with their URL; there is nothing to download.

## Files

| Path | Purpose |
|---|---|
| `~/.config/eclipsec/config.json` | API URL |
| `~/.config/eclipsec/credentials.json` | session token (0600) |
| `~/.config/eclipsec/bridge.pid` | validation bridge daemon PID |
| `~/.config/eclipsec/bridge.log` | validation bridge daemon log |
| `~/.local/share/eclipsec/challenges/<slug>/` | downloaded challenges |

Override with `ECLIPSEC_CONFIG_DIR` / `ECLIPSEC_DATA_DIR` / `ECLIPSEC_TOKEN`.

## Environment variables

- `ECLIPSEC_API_URL` — backend base URL
- `ECLIPSEC_BRIDGE_PORT` — local validation bridge port (default `41977`)
- `ECLIPSEC_TOKEN` — use this token instead of the stored one (CI/scripts)
- `ECLIPSEC_CONFIG_DIR`, `ECLIPSEC_DATA_DIR` — override storage locations

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e . pytest
pytest
```
