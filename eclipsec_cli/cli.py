"""EclipSec CTF CLI entrypoint."""

import sys
from typing import Callable, Dict, Optional

import click

from . import __version__, api, config, guide, runner
from .api import ApiError, AuthError
from .download import DownloadError, download_challenge
from .runner import DockerError


def _ok(message: str) -> None:
    click.secho(f"[OK] {message}", fg="green")


def _warn(message: str) -> None:
    click.secho(f"[WARN] {message}", fg="yellow")


def _die(message: str, code: int = 1) -> None:
    click.secho(f"[ERROR] {message}", fg="red", err=True)
    sys.exit(code)


def _resolve_target_url(target_url: str) -> str:
    if target_url.startswith(("http://", "https://")):
        return target_url
    if target_url.startswith("/"):
        return f"{config.get_api_url()}{target_url}"
    return target_url


def _run_config_show() -> None:
    try:
        current_url = config.get_api_url()
    except ValueError as exc:
        _die(str(exc))
        return
    click.echo(f"API URL     : {current_url}")
    click.echo(f"Logged in as: {config.get_username() or '(not logged in)'}")
    click.echo(f"Config dir  : {config.config_dir()}")
    click.echo(f"Data dir    : {config.data_dir()}")


def _run_config_set_url(url: str) -> None:
    try:
        clean_url = config.set_api_url(url)
    except ValueError as exc:
        _die(str(exc))
        return
    _ok(f"API URL set to {clean_url}")


def _run_auth_register(username: str, email: str, password: str, nationality: str) -> None:
    try:
        profile = api.register(
            username=username,
            email=email,
            password=password,
            nationality=nationality,
        )
    except ApiError as exc:
        _die(str(exc))
        return
    created_name = profile.get("username", username)
    _ok(f"Registered user {created_name}. Run `eclipsec login` to start a session.")


def _run_auth_login(username: str, password: str) -> None:
    try:
        result = api.login(username, password)
    except ApiError as exc:
        _die(str(exc))
        return
    token = result.get("access_token")
    if not token:
        _die("Backend did not return an access token.")
        return
    user = result.get("user") or {}
    saved_username = str(user.get("username") or username)
    config.save_credentials(str(token), saved_username)
    _ok(f"Logged in as {saved_username}")


def _run_auth_whoami() -> None:
    try:
        profile = api.me()
    except (AuthError, ApiError) as exc:
        _die(str(exc))
        return
    click.echo(
        f"{profile.get('username')}  "
        f"(score: {profile.get('score', 0)}, role: {profile.get('role', 'user')})"
    )


def _run_auth_logout() -> None:
    try:
        if config.get_token():
            try:
                api.logout()
            except ApiError as exc:
                _warn(f"Server session revocation skipped: {exc}")
    finally:
        config.clear_credentials()
    _ok("Logged out.")


def _run_challenge_list(category: Optional[str], difficulty: Optional[str]) -> None:
    try:
        items = api.list_challenges(category=category, difficulty=difficulty)
    except ApiError as exc:
        _die(str(exc))
        return
    if not items:
        click.echo("No challenges available.")
        return
    for ch in items:
        solved = "X" if ch.get("is_solved") else " "
        local = "  [local]" if ch.get("repository") else ""
        click.echo(
            f"[{solved}] {str(ch.get('slug', '')):<16} {str(ch.get('title', '')):<32} "
            f"{str(ch.get('category', '')):<10} {str(ch.get('difficulty', '')):<8} "
            f"{ch.get('points', 0)}pts{local}"
        )


def _run_challenge_info(challenge_id: str) -> None:
    try:
        ch = api.get_challenge(challenge_id)
    except ApiError as exc:
        _die(str(exc))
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
        click.echo("  Run locally: eclipsec start " + str(ch.get("slug")))
    elif ch.get("target_url"):
        click.echo(f"\n  Target: {_resolve_target_url(str(ch.get('target_url')))}")


def _run_challenge_start(challenge_id: str, no_run: bool) -> None:
    try:
        instance = api.start_instance(challenge_id)
    except ApiError as exc:
        _die(str(exc))
        return

    ch = instance.get("challenge", {})
    slug = str(ch.get("slug") or challenge_id)
    _ok(f"Instance started (status: {instance.get('status')})")

    repository = ch.get("repository")
    path = ch.get("path")
    target_url = ch.get("target_url")
    if not repository or not path:
        if target_url:
            _ok(f"Hosted web challenge ready at: {_resolve_target_url(str(target_url))}")
        else:
            _warn("This challenge has neither repository source nor target URL.")
        return

    click.echo(f"  Downloading {repository}/{path} ...")
    try:
        challenge_dir = download_challenge(str(repository), str(path), slug)
    except DownloadError as exc:
        _die(str(exc))
        return
    _ok(f"Downloaded to {challenge_dir}")

    if no_run:
        click.echo(f"  Skipped run. Start manually: cd {challenge_dir} && docker compose up --build")
        return

    click.echo("  Starting Docker container ...")
    try:
        runner.up(challenge_dir)
    except DockerError as exc:
        _die(str(exc))
        return

    port = runner.target_port(challenge_dir)
    if port:
        _ok(f"Challenge running at http://localhost:{port}")
    else:
        _ok("Challenge running (see the challenge README for the port).")
    click.echo(f"  Stop it with: eclipsec stop {slug}")


def _run_challenge_stop(challenge_id: str) -> None:
    slug = challenge_id
    try:
        instance = api.stop_instance(challenge_id)
        slug = str(instance.get("challenge", {}).get("slug") or challenge_id)
        _ok(f"Instance stopped (status: {instance.get('status')})")
    except ApiError as exc:
        _warn(f"Backend: {exc}")

    challenge_dir = config.challenges_dir() / slug
    if runner.has_compose_file(challenge_dir):
        click.echo("  Stopping local Docker container ...")
        try:
            runner.down(challenge_dir)
            _ok("Local container stopped.")
        except DockerError as exc:
            _die(str(exc))
    else:
        click.echo("  No local container found for this challenge.")


def _run_challenge_submit(challenge_id: str, flag: str) -> None:
    try:
        result = api.submit_flag(challenge_id, flag)
    except ApiError as exc:
        _die(str(exc))
        return
    if result.get("is_correct"):
        pts = result.get("points_awarded", 0)
        total = result.get("new_total_score")
        msg = str(result.get("message") or "Correct!")
        extra = f" (total score: {total})" if pts else ""
        _ok(f"{msg}{extra}")
    else:
        click.secho(f"[FAIL] {result.get('message', 'Incorrect flag.')}", fg="red")
        sys.exit(2)


def _run_leaderboard(limit: int) -> None:
    try:
        data = api.get_leaderboard(limit=limit)
    except ApiError as exc:
        _die(str(exc))
        return

    entries = data.get("leaderboard") or []
    total_players = data.get("total_players", len(entries))
    if not entries:
        click.echo("No ranked players yet.")
        return

    click.secho(f"Global Leaderboard ({total_players} players)", fg="green", bold=True)
    for entry in entries:
        click.echo(
            f"#{entry.get('rank', '-'):<4} {str(entry.get('username', '')):<24} "
            f"[{str(entry.get('nationality', 'CL')):<4}] "
            f"{entry.get('solves_count', 0):<3} solves  {entry.get('score', 0)} pts"
        )


def _prompt_optional(label: str) -> Optional[str]:
    value = str(click.prompt(label, default="", show_default=False)).strip()
    return value or None


def _build_menu_callbacks() -> Dict[str, Callable[[], None]]:
    return {
        "config_show": _run_config_show,
        "config_set_url": lambda: _run_config_set_url(str(click.prompt("Backend API URL"))),
        "auth_register": lambda: _run_auth_register(
            username=str(click.prompt("Username")),
            email=str(click.prompt("Email")),
            password=str(click.prompt("Password", hide_input=True, confirmation_prompt=True)),
            nationality=str(click.prompt("Nationality", default="CL")),
        ),
        "auth_login": lambda: _run_auth_login(
            username=str(click.prompt("Username or email")),
            password=str(click.prompt("Password", hide_input=True)),
        ),
        "auth_whoami": _run_auth_whoami,
        "challenge_list": lambda: _run_challenge_list(
            category=_prompt_optional("Category filter (blank for all)"),
            difficulty=_prompt_optional("Difficulty filter (blank for all)"),
        ),
        "challenge_info": lambda: _run_challenge_info(str(click.prompt("Challenge ID or slug"))),
        "challenge_start": lambda: _run_challenge_start(
            challenge_id=str(click.prompt("Challenge ID or slug")),
            no_run=click.confirm("Download only without running Docker?", default=False),
        ),
        "challenge_submit": lambda: _run_challenge_submit(
            challenge_id=str(click.prompt("Challenge ID or slug")),
            flag=str(click.prompt("Flag")),
        ),
        "challenge_stop": lambda: _run_challenge_stop(str(click.prompt("Challenge ID or slug"))),
        "leaderboard": lambda: _run_leaderboard(
            int(click.prompt("Max entries", default=20, type=click.IntRange(1, 500)))
        ),
        "auth_logout": _run_auth_logout,
    }


@click.group(
    invoke_without_command=True,
    help="EclipSec CTF command-line client. Run without arguments to view predefined commands.",
)
@click.version_option(__version__, prog_name="eclipsec")
@click.pass_context
def main(ctx: click.Context) -> None:
    if ctx.invoked_subcommand is None:
        click.echo(guide.render_command_catalog())


@main.command("commands", help="Show predefined CLI commands and quickstart workflow.")
@click.option(
    "--category",
    default=None,
    help="Filter commands by category (config, auth, challenge, general).",
)
def commands_cmd(category: Optional[str]) -> None:
    try:
        click.echo(guide.render_command_catalog(category_filter=category))
    except ValueError as exc:
        _die(str(exc))


@main.command("menu", help="Open an interactive menu of predefined CTF commands.")
def menu_cmd() -> None:
    guide.run_interactive_menu(_build_menu_callbacks())


@main.command("completion", help="Generate shell autocompletion script (bash, zsh, powershell).")
@click.argument("shell")
def completion_cmd(shell: str) -> None:
    try:
        click.echo(guide.generate_shell_completion(shell))
    except ValueError as exc:
        _die(str(exc))


@main.group(name="config", help="Manage CLI configuration.")
def config_cmd() -> None:
    pass


@config_cmd.command("show", help="Show the current configuration.")
def config_show() -> None:
    _run_config_show()


@config_cmd.command("set-url", help="Set the backend API URL.")
@click.argument("url")
def config_set_url(url: str) -> None:
    _run_config_set_url(url)


@main.group(help="Authenticate against the EclipSec backend.")
def auth() -> None:
    pass


@auth.command("register", help="Create a new player account.")
@click.option("-u", "--username", prompt="Username", help="Handle (3-50 alphanumeric chars).")
@click.option("-e", "--email", prompt="Email", help="Player email.")
@click.option("-p", "--password", prompt=True, hide_input=True, confirmation_prompt=True, help="Password.")
@click.option("-n", "--nationality", default="CL", show_default=True, help="Country ISO code.")
def auth_register(username: str, email: str, password: str, nationality: str) -> None:
    _run_auth_register(username=username, email=email, password=password, nationality=nationality)


@auth.command("login", help="Log in and store a session token.")
@click.option("-u", "--username", prompt="Username or email", help="Username or email.")
@click.option("-p", "--password", prompt=True, hide_input=True, help="Password.")
def auth_login(username: str, password: str) -> None:
    _run_auth_login(username=username, password=password)


@auth.command("whoami", help="Show the authenticated user.")
def auth_whoami() -> None:
    _run_auth_whoami()


@auth.command("logout", help="Revoke backend session and remove local credentials.")
def auth_logout() -> None:
    _run_auth_logout()


@main.group(help="Browse and run challenges.")
def challenge() -> None:
    pass


@challenge.command("list", help="List available challenges.")
@click.option("--category", default=None, help="Filter by category (e.g. web).")
@click.option("--difficulty", default=None, help="Filter by difficulty (EASY/MEDIUM/HARD/INSANE).")
def challenge_list(category: Optional[str], difficulty: Optional[str]) -> None:
    _run_challenge_list(category=category, difficulty=difficulty)


@challenge.command("info", help="Show challenge details.")
@click.argument("challenge_id")
def challenge_info(challenge_id: str) -> None:
    _run_challenge_info(challenge_id)


@challenge.command("start", help="Start a challenge instance and run it locally.")
@click.argument("challenge_id")
@click.option("--no-run", is_flag=True, help="Download only; do not run Docker.")
def challenge_start(challenge_id: str, no_run: bool) -> None:
    _run_challenge_start(challenge_id, no_run=no_run)


@challenge.command("stop", help="Stop a challenge instance and its local container.")
@click.argument("challenge_id")
def challenge_stop(challenge_id: str) -> None:
    _run_challenge_stop(challenge_id)


@challenge.command("submit", help="Submit a flag for validation.")
@click.argument("challenge_id")
@click.argument("flag")
def challenge_submit(challenge_id: str, flag: str) -> None:
    _run_challenge_submit(challenge_id, flag)


@main.command("leaderboard", help="Show the global CTF player leaderboard.")
@click.option("--limit", default=20, show_default=True, type=click.IntRange(1, 500), help="Max rows.")
def leaderboard_cmd(limit: int) -> None:
    _run_leaderboard(limit)


@main.command("login", help="Shortcut for `eclipsec auth login`.")
@click.option("-u", "--username", prompt="Username or email", help="Username or email.")
@click.option("-p", "--password", prompt=True, hide_input=True, help="Password.")
def shortcut_login(username: str, password: str) -> None:
    _run_auth_login(username=username, password=password)


@main.command("logout", help="Shortcut for `eclipsec auth logout`.")
def shortcut_logout() -> None:
    _run_auth_logout()


@main.command("whoami", help="Shortcut for `eclipsec auth whoami`.")
def shortcut_whoami() -> None:
    _run_auth_whoami()


@main.command("list", help="Shortcut for `eclipsec challenge list`.")
@click.option("--category", default=None, help="Filter by category (e.g. web).")
@click.option("--difficulty", default=None, help="Filter by difficulty (EASY/MEDIUM/HARD/INSANE).")
def shortcut_list(category: Optional[str], difficulty: Optional[str]) -> None:
    _run_challenge_list(category=category, difficulty=difficulty)


@main.command("info", help="Shortcut for `eclipsec challenge info`.")
@click.argument("challenge_id")
def shortcut_info(challenge_id: str) -> None:
    _run_challenge_info(challenge_id)


@main.command("start", help="Shortcut for `eclipsec challenge start`.")
@click.argument("challenge_id")
@click.option("--no-run", is_flag=True, help="Download only; do not run Docker.")
def shortcut_start(challenge_id: str, no_run: bool) -> None:
    _run_challenge_start(challenge_id, no_run=no_run)


@main.command("stop", help="Shortcut for `eclipsec challenge stop`.")
@click.argument("challenge_id")
def shortcut_stop(challenge_id: str) -> None:
    _run_challenge_stop(challenge_id)


@main.command("submit", help="Shortcut for `eclipsec challenge submit`.")
@click.argument("challenge_id")
@click.argument("flag")
def shortcut_submit(challenge_id: str, flag: str) -> None:
    _run_challenge_submit(challenge_id, flag)


if __name__ == "__main__":  # pragma: no cover
    main()
