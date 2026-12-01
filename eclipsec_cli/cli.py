"""EclipSec CTF CLI entrypoint.

Commands:
  eclipsec auth login / link / whoami / logout
  eclipsec bridge start / stop / status
  eclipsec config set-url <url> / show
  eclipsec challenge list [--category] [--difficulty]
  eclipsec challenge info <id|slug>
  eclipsec challenge start <id|slug>
  eclipsec challenge stop <id|slug>
  eclipsec challenge submit <id|slug> <FLAG>
"""

import json
import os
import sys
from pathlib import Path
from typing import Optional

import click

from . import __version__, api, bridge, config
from .api import ApiError, AuthError
from .bridge import BridgeError
from .download import DownloadError, download_challenge
from .runner import DockerError, down, find_compose_file, target_port, up


def _die(message: str) -> None:
    click.secho(f"✗ {message}", fg="red", err=True)
    sys.exit(1)


@click.group(help="EclipSec CTF command-line client.")
@click.version_option(__version__, prog_name="eclipsec")
def main() -> None:
    pass


# ── config ────────────────────────────────────────────────────────────────
@main.group(name="config", help="Manage CLI configuration.")
def config_cmd() -> None:
    pass


@config_cmd.command("show", help="Show the current configuration.")
def config_show() -> None:
    click.echo(f"API URL : {config.get_api_url()}")
    click.echo(f"Logged in as: {config.get_username() or '(not logged in)'}")
    click.echo(f"Config dir : {config.config_dir()}")
    click.echo(f"Data dir   : {config.data_dir()}")


@config_cmd.command("set-url", help="Set the backend API URL.")
@click.argument("url")
def config_set_url(url: str) -> None:
    config.set_api_url(url)
    click.secho(f"✓ API URL set to {config.get_api_url()}", fg="green")


# ── auth ──────────────────────────────────────────────────────────────────
@main.group(help="Authenticate against the EclipSec backend.")
def auth() -> None:
    pass


@auth.command("login", help="Log in and store a session token.")
@click.option("-u", "--username", prompt="Username or email", help="Username or email.")
@click.option("-p", "--password", prompt=True, hide_input=True, help="Password.")
def auth_login(username: str, password: str) -> None:
    try:
        result = api.login(username, password)
    except ApiError as e:
        _die(str(e))
        return
    if result.get("mfa_required"):
        mfa_token = result.get("mfa_token")
        if not mfa_token:
            _die("Backend requested MFA but did not return an MFA token.")
            return
        code = click.prompt("MFA Code (6 digits or backup code)")
        try:
            result = api.verify_mfa(mfa_token, code.strip())
        except ApiError as e:
            _die(str(e))
            return
    token = result.get("access_token")
    if not token:
        _die("Backend did not return an access token.")
        return
    user = result.get("user") or {}
    config.save_credentials(token, user.get("username", username))
    click.secho(f"✓ Logged in as {user.get('username', username)}", fg="green")


def _find_link_file() -> Optional[Path]:
    search_dirs = [
        Path.cwd(),
        Path.home() / "Downloads",
        Path.home() / "Descargas",
    ]
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        search_dirs.append(Path(userprofile) / "Downloads")

    seen = set()
    candidates = []
    for directory in search_dirs:
        try:
            resolved_dir = directory.resolve()
        except OSError:
            resolved_dir = directory
        if resolved_dir in seen or not directory.is_dir():
            continue
        seen.add(resolved_dir)
        for match in directory.glob("eclipsec-link*.json"):
            if match.is_file():
                candidates.append(match)

    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


@auth.command("link", help="Link account from an eclipsec-link*.json file and optionally start a challenge.")
@click.argument("link_file", required=False, type=click.Path(dir_okay=False, path_type=Path))
@click.option("--no-start", is_flag=True, help="Link account only; do not start challenge_id if present.")
def auth_link(link_file: Optional[Path], no_start: bool) -> None:
    target = link_file if link_file is not None else _find_link_file()
    if target is None:
        _die("No eclipsec-link*.json file found in ./, ~/Downloads, ~/Descargas, or %USERPROFILE%/Downloads.")
        return
    if not target.is_file():
        _die(f"Link file not found: {target}")
        return

    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        _die(f"Could not read link file {target}: {e}")
        return

    if not isinstance(data, dict):
        _die("Invalid link file: expected a JSON object.")
        return

    token = data.get("token")
    if not isinstance(token, str) or not token.strip():
        _die("Invalid link file: missing 'token'.")
        return
    token = token.strip()

    api_url = data.get("api_url")
    if isinstance(api_url, str) and api_url.strip():
        config.set_api_url(api_url.strip())

    username = data.get("username") if isinstance(data.get("username"), str) else None
    config.save_credentials(token, username)

    try:
        profile = api.me()
    except ApiError as e:
        config.clear_credentials()
        _die(f"Session verification failed: {e}")
        return

    verified_username = profile.get("username") or username
    config.save_credentials(token, verified_username)

    try:
        target.unlink()
    except OSError as e:
        click.secho(f"  Warning: could not delete {target}: {e}", fg="yellow")

    click.secho(f"✓ Linked as {verified_username}", fg="green")

    try:
        bridge.ensure_bridge_running()
        click.secho(f"✓ Validation bridge ready at http://127.0.0.1:{bridge.get_bridge_port()}", fg="green")
    except BridgeError as e:
        click.secho(f"  Warning: validation bridge could not start: {e}", fg="yellow")

    challenge_id = data.get("challenge_id")
    if isinstance(challenge_id, str) and challenge_id.strip() and not no_start:
        click.echo(f"  Starting linked challenge {challenge_id.strip()} ...")
        _start_challenge_workflow(challenge_id.strip(), no_run=False)


@auth.command("whoami", help="Show the authenticated user.")
def auth_whoami() -> None:
    try:
        profile = api.me()
    except AuthError as e:
        _die(str(e))
        return
    except ApiError as e:
        _die(str(e))
        return
    click.echo(f"{profile.get('username')}  (score: {profile.get('score', 0)}, role: {profile.get('role', 'user')})")


@auth.command("logout", help="Remove the stored session token.")
def auth_logout() -> None:
    config.clear_credentials()
    click.secho("✓ Logged out.", fg="green")


# ── bridge ─────────────────────────────────────────────────────────────────
@main.group(name="bridge", help="Manage the local flag-validation HTTP bridge.")
def bridge_cmd() -> None:
    pass


@bridge_cmd.command("start", help="Start the local validation bridge.")
@click.option("--foreground", is_flag=True, help="Run the bridge in the foreground instead of daemonizing.")
def bridge_start(foreground: bool) -> None:
    if foreground:
        port = bridge.get_bridge_port()
        click.echo(f"Starting EclipSec validation bridge on 0.0.0.0:{port} ...")
        try:
            bridge.run_bridge(port=port)
        except OSError as e:
            _die(f"Could not start bridge: {e}")
        return

    already = bridge.is_bridge_running()
    try:
        bridge.ensure_bridge_running()
    except BridgeError as e:
        _die(str(e))
        return
    info = bridge.bridge_status()
    if already:
        click.secho(
            f"✓ Validation bridge already running at {info['url']} (pid: {info.get('pid')})",
            fg="green",
        )
    else:
        click.secho(
            f"✓ Validation bridge started at {info['url']} (pid: {info.get('pid')})",
            fg="green",
        )


@bridge_cmd.command("stop", help="Stop the local validation bridge.")
def bridge_stop() -> None:
    try:
        stopped = bridge.stop_bridge()
    except BridgeError as e:
        _die(str(e))
        return
    if stopped:
        click.secho("✓ Validation bridge stopped.", fg="green")
    else:
        click.echo("Validation bridge is not running.")


@bridge_cmd.command("status", help="Show the local validation bridge status.")
def bridge_status_cmd() -> None:
    info = bridge.bridge_status()
    state = "running" if info.get("running") else "stopped"
    click.echo(f"Status        : {state}")
    click.echo(f"PID           : {info.get('pid') or '-'}")
    click.echo(f"URL           : {info.get('url')}")
    click.echo(f"Authenticated : {'yes' if info.get('authenticated') else 'no'}")
    click.echo(f"Username      : {info.get('username') or '(not logged in)'}")
    click.echo(f"API URL       : {info.get('api_url')}")


# ── challenge ──────────────────────────────────────────────────────────────
@main.group(help="Browse and run challenges.")
def challenge() -> None:
    pass


@challenge.command("list", help="List available challenges.")
@click.option("--category", default=None, help="Filter by category (e.g. web).")
@click.option("--difficulty", default=None, help="Filter by difficulty (EASY/MEDIUM/HARD/INSANE).")
def challenge_list(category, difficulty) -> None:
    try:
        items = api.list_challenges(category=category, difficulty=difficulty)
    except ApiError as e:
        _die(str(e))
        return
    if not items:
        click.echo("No challenges available.")
        return
    for ch in items:
        solved = "✓" if ch.get("is_solved") else " "
        local = "  [local]" if ch.get("repository") else ""
        click.echo(
            f"[{solved}] {ch.get('slug'):<16} {ch.get('title'):<32} "
            f"{ch.get('category'):<10} {ch.get('difficulty'):<8} {ch.get('points')}pts{local}"
        )


@challenge.command("info", help="Show challenge details.")
@click.argument("challenge_id")
def challenge_info(challenge_id: str) -> None:
    try:
        ch = api.get_challenge(challenge_id)
    except ApiError as e:
        _die(str(e))
        return
    click.secho(f"{ch.get('title')} ({ch.get('slug')})", fg="green", bold=True)
    click.echo(f"  Category   : {ch.get('category')}")
    click.echo(f"  Difficulty : {ch.get('difficulty')}")
    click.echo(f"  Points     : {ch.get('points')}")
    click.echo(f"  Version    : {ch.get('version')}")
    click.echo(f"  Solved     : {'yes' if ch.get('is_solved') else 'no'}")
    if ch.get("description"):
        click.echo(f"\n  {ch.get('description')}")
    if ch.get("hints"):
        click.echo(f"\n  Hint: {ch.get('hints')}")
    if ch.get("repository"):
        click.echo(f"\n  Source: {ch.get('repository')} / {ch.get('path')}")
        click.echo("  Run locally: eclipsec challenge start " + str(ch.get("slug")))
    elif ch.get("target_url"):
        click.echo(f"\n  Target: {ch.get('target_url')}")


def _start_challenge_workflow(challenge_id: str, no_run: bool = False) -> None:
    try:
        instance = api.start_instance(challenge_id)
    except ApiError as e:
        _die(str(e))
        return

    ch = instance.get("challenge", {})
    slug = ch.get("slug") or challenge_id
    click.secho(f"✓ Instance started (status: {instance.get('status')})", fg="green")

    repository = ch.get("repository")
    path = ch.get("path")
    if not repository or not path:
        click.secho(
            "  This challenge has no downloadable source "
            f"({ch.get('target_url') or 'no target'}). Nothing to run locally.",
            fg="yellow",
        )
        return

    click.echo(f"  Downloading {repository}/{path} ...")
    try:
        challenge_dir = download_challenge(repository, path, slug)
    except DownloadError as e:
        _die(str(e))
        return
    click.secho(f"  ✓ Downloaded to {challenge_dir}", fg="green")

    if no_run:
        click.echo(f"  Skipped run. To start it yourself: cd {challenge_dir} && docker compose up --build")
        return

    try:
        bridge.ensure_bridge_running()
        click.secho(f"  ✓ Validation bridge ready at http://127.0.0.1:{bridge.get_bridge_port()}", fg="green")
    except BridgeError as e:
        click.secho(f"  Warning: validation bridge could not start: {e}", fg="yellow")

    click.echo("  Starting Docker container ...")
    try:
        up(challenge_dir)
    except DockerError as e:
        _die(str(e))
        return

    port = target_port(challenge_dir)
    if port:
        click.secho(f"\n✓ Challenge running at http://localhost:{port}", fg="green", bold=True)
    else:
        click.secho("\n✓ Challenge running (see the challenge README for the port).", fg="green")
    click.echo(f"  Stop it with: eclipsec challenge stop {slug}")


@challenge.command("start", help="Start a challenge instance and run it locally.")
@click.argument("challenge_id")
@click.option("--no-run", is_flag=True, help="Download only; do not run Docker.")
def challenge_start(challenge_id: str, no_run: bool) -> None:
    _start_challenge_workflow(challenge_id, no_run=no_run)


@challenge.command("stop", help="Stop a challenge instance and its local container.")
@click.argument("challenge_id")
def challenge_stop(challenge_id: str) -> None:
    # Resolve the slug so we know which local directory to tear down.
    slug = challenge_id
    try:
        instance = api.stop_instance(challenge_id)
        slug = instance.get("challenge", {}).get("slug", challenge_id)
        click.secho(f"✓ Instance stopped (status: {instance.get('status')})", fg="green")
    except ApiError as e:
        # Even if the backend has no running instance, still try to tear down locally.
        click.secho(f"  Backend: {e}", fg="yellow")

    challenge_dir = config.challenges_dir() / slug
    if find_compose_file(challenge_dir) is not None:
        click.echo("  Stopping local Docker container ...")
        try:
            down(challenge_dir)
            click.secho("✓ Local container stopped.", fg="green")
        except DockerError as e:
            _die(str(e))
    else:
        click.echo("  No local container found for this challenge.")


@challenge.command("submit", help="Submit a flag for validation.")
@click.argument("challenge_id")
@click.argument("flag")
def challenge_submit(challenge_id: str, flag: str) -> None:
    try:
        result = api.submit_flag(challenge_id, flag)
    except ApiError as e:
        _die(str(e))
        return
    if result.get("is_correct"):
        pts = result.get("points_awarded", 0)
        total = result.get("new_total_score")
        msg = result.get("message", "Correct!")
        extra = f" — total score: {total}" if pts else ""
        click.secho(f"✓ {msg}{extra}", fg="green", bold=True)
    else:
        click.secho(f"✗ {result.get('message', 'Incorrect flag.')}", fg="red")
        sys.exit(2)


if __name__ == "__main__":  # pragma: no cover
    main()
