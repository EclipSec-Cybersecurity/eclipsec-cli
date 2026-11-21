# EclipSec CLI

Command-line client for the [EclipSec CTF](https://eclipsec.cl) platform.

Authenticate, browse challenges, check rankings, and run downloadable challenges
locally with Docker. Challenges are downloaded from the configured public repository
(`repository`/`path` metadata returned by the backend) with strict path and symlink
validation; flags are validated by the EclipSec backend (`POST /api/v1/challenges/{slug}/submit`).

## Install

```bash
pip install -e .
```

Requires Python 3.9+ and Docker (with the Compose plugin) for local containerized challenges.

## Configure

By default the CLI targets `http://localhost:8000`. Configure a remote backend URL
or override it via `ECLIPSEC_API_URL`:

```bash
eclipsec config set-url https://api.ctf-academia.example.com
eclipsec config show
```

Only `http://` and `https://` URLs without embedded credentials are accepted.

## Usage

```bash
# Register and authenticate (session token stored with 0600 permissions)
eclipsec auth register -u hacker1 -e hacker1@example.com
eclipsec auth login
eclipsec auth whoami
eclipsec auth logout          # revokes JWT on backend and removes local credentials

# Browse challenges & leaderboard
eclipsec challenge list
eclipsec challenge list --category web --difficulty EASY
eclipsec challenge info web-001
eclipsec leaderboard --limit 20

# Start a challenge instance (local Docker download or hosted target URL)
eclipsec challenge start web-001
eclipsec challenge start web-001 --no-run

# Submit a flag
eclipsec challenge submit web-001 "EclipSec{...}"

# Stop instance
eclipsec challenge stop web-001
```

## Local Files

| Path | Purpose |
|---|---|
| `~/.config/eclipsec/config.json` | Backend API URL (`UTF-8`) |
| `~/.config/eclipsec/credentials.json` | Session token (`0600`, atomic writes) |
| `~/.local/share/eclipsec/challenges/<slug>/` | Downloaded local challenge environments |

Override locations or credentials with `ECLIPSEC_CONFIG_DIR`, `ECLIPSEC_DATA_DIR`,
`ECLIPSEC_API_URL`, or `ECLIPSEC_TOKEN`.

## Development and Testing

```bash
python -m venv .venv
pip install -e ".[dev]"
pytest -v
```
