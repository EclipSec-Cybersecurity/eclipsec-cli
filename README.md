# EclipSec CLI

Command-line client for the [EclipSec CTF](https://eclipsec.cl) platform.

Authenticate, browse challenges, and **run them locally** with Docker. Challenges
are downloaded on demand from the public challenge repository
([`ElRetrillo/retos_ctf`](https://github.com/ElRetrillo/retos_ctf)); flags are
validated by the EclipSec backend, which is the single source of truth for scoring.

The CLI never runs Docker on a remote host, never talks to the database, and
never needs a GitHub token — the challenge repo is public.

## Install

```bash
pip install -e .          # from this directory
# or, once published:
# pipx install eclipsec-cli
```

Requires Python 3.9+ and Docker (with the Compose plugin) to run challenges.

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
eclipsec auth login            # prompts for username/email and password
eclipsec auth whoami
eclipsec auth logout

# Browse
eclipsec challenge list
eclipsec challenge list --category web --difficulty EASY
eclipsec challenge info web-sqli-001

# Run a local challenge end to end
eclipsec challenge start web-sqli-001     # start instance -> download -> docker compose up
#   -> Challenge running at http://localhost:8080
eclipsec challenge start web-sqli-001 --no-run   # download only

# Submit the flag you found
eclipsec challenge submit web-sqli-001 'EclipSec{...}'

# Tear down
eclipsec challenge stop web-sqli-001       # stop instance -> docker compose down
```

## How `start` works

1. `POST /api/v1/challenges/{id}/start` — the backend records your instance and
   returns the challenge's `repository` and `path`.
2. The CLI downloads that subdirectory from the public repo (GitHub codeload
   tarball, extracted safely — path traversal is rejected).
3. `docker compose up --build -d` runs the challenge on your machine, on the port
   declared in the challenge's `eclipsec.yaml`.

Hosted challenges (those with a public `target_url` instead of a repository) are
reported by `start`/`info` with their URL; there is nothing to download.

## Files

| Path | Purpose |
|---|---|
| `~/.config/eclipsec/config.json` | API URL |
| `~/.config/eclipsec/credentials.json` | session token (0600) |
| `~/.local/share/eclipsec/challenges/<slug>/` | downloaded challenges |

Override with `ECLIPSEC_CONFIG_DIR` / `ECLIPSEC_DATA_DIR` / `ECLIPSEC_TOKEN`.

## Environment variables

- `ECLIPSEC_API_URL` — backend base URL
- `ECLIPSEC_TOKEN` — use this token instead of the stored one (CI/scripts)
- `ECLIPSEC_CONFIG_DIR`, `ECLIPSEC_DATA_DIR` — override storage locations

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e . pytest
pytest
```
