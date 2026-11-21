# EclipSec CLI

Command-line client for the [EclipSec CTF](https://eclipsec.cl) platform.

Authenticate, browse challenges, check rankings, use predefined shortcuts or
the interactive launcher, and run downloadable challenges locally with Docker.
Challenges are downloaded from the configured public repository
(`repository`/`path` metadata returned by the backend) with strict path and symlink
validation; flags are validated by the EclipSec backend (`POST /api/v1/challenges/{slug}/submit`).

## Install

```bash
pip install -e .
```

Requires Python 3.9+ and Docker (with the Compose plugin) for local containerized challenges.

## Quick Discovery and Interactive Mode

Run `eclipsec` with no arguments (or `eclipsec commands`) at any time to see all
predefined commands, shortcuts, active session info, and the 5-step quickstart workflow:

```bash
eclipsec
eclipsec commands
eclipsec commands --category challenge
eclipsec menu
```

## Configure

By default the CLI targets `http://localhost:8000`. Configure a remote backend URL
or override it via `ECLIPSEC_API_URL`:

```bash
eclipsec config set-url https://api.ctf-academia.example.com
eclipsec config show
```

Only `http://` and `https://` URLs without embedded credentials are accepted.

## Usage and Shortcuts

```bash
# Register and authenticate (session token stored with 0600 permissions)
eclipsec auth register -u hacker1 -e hacker1@example.com
eclipsec login                 # shortcut for: eclipsec auth login
eclipsec whoami                # shortcut for: eclipsec auth whoami
eclipsec logout                # shortcut for: eclipsec auth logout (revokes JWT)

# Browse challenges and leaderboard
eclipsec list                  # shortcut for: eclipsec challenge list
eclipsec list --category web --difficulty EASY
eclipsec info web-001          # shortcut for: eclipsec challenge info web-001
eclipsec leaderboard --limit 20

# Start, validate, and stop challenges
eclipsec start web-001         # shortcut for: eclipsec challenge start web-001
eclipsec start web-001 --no-run
eclipsec submit web-001 "EclipSec{...}"
eclipsec stop web-001
```

## Shell Autocompletion

Generate autocompletion scripts for Bash, Zsh, or PowerShell:

```bash
# Bash
eval "$(eclipsec completion bash)"

# Zsh
eval "$(eclipsec completion zsh)"

# PowerShell
eclipsec completion powershell | Out-String | Invoke-Expression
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
pyrefly check .
pytest -v
```
