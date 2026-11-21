"""Predefined command catalog, interactive guided menu, and shell completion."""

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

import click

from . import config


@dataclass(frozen=True)
class CommandPreset:
    category: str
    command: str
    shortcut: str
    description: str
    example: str


VALID_CATEGORIES: Tuple[str, ...] = ("config", "auth", "challenge", "general")
SUPPORTED_SHELLS: Tuple[str, ...] = ("bash", "zsh", "powershell")

COMMAND_PRESETS: Tuple[CommandPreset, ...] = (
    CommandPreset(
        category="config",
        command="eclipsec config show",
        shortcut="-",
        description="Show current API URL, active user, and local directories.",
        example="eclipsec config show",
    ),
    CommandPreset(
        category="config",
        command="eclipsec config set-url <url>",
        shortcut="-",
        description="Set backend API URL (http/https only).",
        example="eclipsec config set-url https://api.ctf-academia.example.com",
    ),
    CommandPreset(
        category="auth",
        command="eclipsec auth register",
        shortcut="-",
        description="Create a new CTF player account.",
        example="eclipsec auth register -u hacker1 -e hacker1@example.com",
    ),
    CommandPreset(
        category="auth",
        command="eclipsec auth login",
        shortcut="eclipsec login",
        description="Authenticate and store a scoped CLI session token.",
        example="eclipsec login",
    ),
    CommandPreset(
        category="auth",
        command="eclipsec auth whoami",
        shortcut="eclipsec whoami",
        description="Display current authenticated player profile and score.",
        example="eclipsec whoami",
    ),
    CommandPreset(
        category="auth",
        command="eclipsec auth logout",
        shortcut="eclipsec logout",
        description="Revoke active JWT on backend and remove local credentials.",
        example="eclipsec logout",
    ),
    CommandPreset(
        category="challenge",
        command="eclipsec challenge list [--category] [--difficulty]",
        shortcut="eclipsec list",
        description="List active challenges with solve status and points.",
        example="eclipsec list --category web --difficulty EASY",
    ),
    CommandPreset(
        category="challenge",
        command="eclipsec challenge info <id|slug>",
        shortcut="eclipsec info <id|slug>",
        description="Inspect description, hints, and launch mode for a challenge.",
        example="eclipsec info web-001",
    ),
    CommandPreset(
        category="challenge",
        command="eclipsec challenge start <id|slug> [--no-run]",
        shortcut="eclipsec start <id|slug>",
        description="Start instance and run local container or print hosted URL.",
        example="eclipsec start web-001",
    ),
    CommandPreset(
        category="challenge",
        command="eclipsec challenge submit <id|slug> <flag>",
        shortcut="eclipsec submit <id|slug> <flag>",
        description="Submit a flag to backend HMAC validation.",
        example='eclipsec submit web-001 "EclipSec{...}"',
    ),
    CommandPreset(
        category="challenge",
        command="eclipsec challenge stop <id|slug>",
        shortcut="eclipsec stop <id|slug>",
        description="Stop instance and tear down local Docker container.",
        example="eclipsec stop web-001",
    ),
    CommandPreset(
        category="general",
        command="eclipsec leaderboard [--limit N]",
        shortcut="-",
        description="View top ranked players and solves count.",
        example="eclipsec leaderboard --limit 20",
    ),
    CommandPreset(
        category="general",
        command="eclipsec menu",
        shortcut="-",
        description="Open interactive guided command launcher.",
        example="eclipsec menu",
    ),
    CommandPreset(
        category="general",
        command="eclipsec commands [--category]",
        shortcut="eclipsec",
        description="Print this predefined commands catalog and workflow.",
        example="eclipsec commands --category challenge",
    ),
    CommandPreset(
        category="general",
        command="eclipsec completion <bash|zsh|powershell>",
        shortcut="-",
        description="Output shell autocompletion script.",
        example="eclipsec completion powershell",
    ),
)

MENU_ITEMS: Tuple[Tuple[str, str, str], ...] = (
    ("1", "config_show", "Show current configuration"),
    ("2", "config_set_url", "Set backend API URL"),
    ("3", "auth_register", "Register new player account"),
    ("4", "auth_login", "Login and save CLI token"),
    ("5", "auth_whoami", "Show authenticated player (whoami)"),
    ("6", "challenge_list", "List available challenges"),
    ("7", "challenge_info", "Inspect challenge details"),
    ("8", "challenge_start", "Start challenge instance"),
    ("9", "challenge_submit", "Submit challenge flag"),
    ("10", "challenge_stop", "Stop challenge instance"),
    ("11", "leaderboard", "Show global leaderboard"),
    ("12", "auth_logout", "Logout and revoke session"),
)


def render_command_catalog(category_filter: Optional[str] = None) -> str:
    """Build a human-readable catalog of predefined CLI commands."""
    selected: Tuple[str, ...]
    if category_filter is not None:
        normalized = category_filter.strip().lower()
        if normalized not in VALID_CATEGORIES:
            allowed = ", ".join(VALID_CATEGORIES)
            raise ValueError(f"Unknown category {category_filter!r}. Choose one of: {allowed}.")
        selected = (normalized,)
    else:
        selected = VALID_CATEGORIES

    try:
        current_url = config.get_api_url()
    except ValueError as exc:
        current_url = f"invalid ({exc})"
    active_user = config.get_username() or "(not logged in)"

    lines: List[str] = [
        "EclipSec CTF CLI - Predefined Commands",
        f"API URL : {current_url}",
        f"Session : {active_user}",
        "",
    ]

    for category in selected:
        lines.append(f"[{category.upper()}]")
        for item in COMMAND_PRESETS:
            if item.category != category:
                continue
            shortcut_note = f"  (shortcut: {item.shortcut})" if item.shortcut != "-" else ""
            lines.append(f"  {item.command:<46}{shortcut_note}")
            lines.append(f"      {item.description}")
            lines.append(f"      Example: {item.example}")
        lines.append("")

    if category_filter is None:
        lines.extend(
            [
                "Quickstart CTF Workflow:",
                "  1. eclipsec config set-url <BACKEND_URL>",
                "  2. eclipsec login",
                "  3. eclipsec list",
                "  4. eclipsec start <challenge-slug>",
                '  5. eclipsec submit <challenge-slug> "EclipSec{...}"',
                "",
                "Tip: Run `eclipsec menu` for interactive mode or `eclipsec <command> --help` for flags.",
            ]
        )

    return "\n".join(lines)


def generate_shell_completion(shell: str) -> str:
    """Return a shell completion script for bash, zsh, or powershell."""
    normalized = (shell or "").strip().lower()
    if normalized not in SUPPORTED_SHELLS:
        allowed = ", ".join(SUPPORTED_SHELLS)
        raise ValueError(f"Unsupported shell {shell!r}. Choose one of: {allowed}.")

    root_words = (
        "config auth challenge leaderboard commands menu completion "
        "login logout whoami list info start stop submit --help --version"
    )
    if normalized == "bash":
        return "\n".join(
            [
                "_eclipsec_completions() {",
                "    local cur prev",
                '    cur="${COMP_WORDS[COMP_CWORD]}"',
                '    prev="${COMP_WORDS[COMP_CWORD-1]}"',
                '    case "${prev}" in',
                '        config) COMPREPLY=( $(compgen -W "show set-url" -- "${cur}") ); return 0 ;;',
                '        auth) COMPREPLY=( $(compgen -W "register login whoami logout" -- "${cur}") ); return 0 ;;',
                '        challenge) COMPREPLY=( $(compgen -W "list info start stop submit" -- "${cur}") ); return 0 ;;',
                '        completion) COMPREPLY=( $(compgen -W "bash zsh powershell" -- "${cur}") ); return 0 ;;',
                "    esac",
                f'    COMPREPLY=( $(compgen -W "{root_words}" -- "${{cur}}") )',
                "}",
                "complete -F _eclipsec_completions eclipsec",
            ]
        )

    if normalized == "zsh":
        return "\n".join(
            [
                "#compdef eclipsec",
                "_eclipsec() {",
                "    local -a commands",
                "    commands=(",
                "        'config:Manage CLI configuration'",
                "        'auth:Authenticate player session'",
                "        'challenge:Browse, launch, and solve challenges'",
                "        'leaderboard:Show global rankings'",
                "        'commands:Show predefined commands catalog'",
                "        'menu:Open interactive guided launcher'",
                "        'completion:Generate shell autocomplete script'",
                "        'login:Shortcut for auth login'",
                "        'logout:Shortcut for auth logout'",
                "        'whoami:Shortcut for auth whoami'",
                "        'list:Shortcut for challenge list'",
                "        'info:Shortcut for challenge info'",
                "        'start:Shortcut for challenge start'",
                "        'stop:Shortcut for challenge stop'",
                "        'submit:Shortcut for challenge submit'",
                "    )",
                "    _describe 'command' commands",
                "}",
                "_eclipsec \"$@\"",
            ]
        )

    ps_words = ", ".join(f"'{word}'" for word in root_words.split())
    return "\n".join(
        [
            "Register-ArgumentCompleter -Native -CommandName eclipsec -ScriptBlock {",
            "    param($wordToComplete, $commandAst, $cursorPosition)",
            f"    $rootCommands = @({ps_words})",
            "    $subCommands = @{",
            "        'config' = @('show', 'set-url')",
            "        'auth' = @('register', 'login', 'whoami', 'logout')",
            "        'challenge' = @('list', 'info', 'start', 'stop', 'submit')",
            "        'completion' = @('bash', 'zsh', 'powershell')",
            "    }",
            "    $tokens = $commandAst.CommandElements | ForEach-Object { $_.Extent.Text }",
            "    if ($tokens.Count -ge 2 -and $subCommands.ContainsKey($tokens[1])) {",
            "        $candidates = $subCommands[$tokens[1]]",
            "    } else {",
            "        $candidates = $rootCommands",
            "    }",
            '    $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {',
            "        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)",
            "    }",
            "}",
        ]
    )


def run_interactive_menu(callbacks: Dict[str, Callable[[], None]]) -> None:
    """Display a numbered menu of predefined actions until the user exits."""
    action_map = {num: (key, label) for num, key, label in MENU_ITEMS}

    while True:
        click.echo("")
        click.secho("EclipSec CLI - Interactive Menu", fg="green", bold=True)
        for num, _, label in MENU_ITEMS:
            click.echo(f"  {num:>2}. {label}")
        click.echo("   0. Exit")

        try:
            choice = click.prompt("Select option", default="0", show_default=False).strip()
        except (click.Abort, EOFError, KeyboardInterrupt):
            click.echo("\nExiting EclipSec CLI.")
            return

        if choice in ("0", "q", "quit", "exit"):
            click.echo("Exiting EclipSec CLI.")
            return

        selected = action_map.get(choice)
        if not selected:
            click.secho(f"[WARN] Invalid option {choice!r}. Choose 0-12.", fg="yellow")
            continue

        action_key, _ = selected
        callback = callbacks.get(action_key)
        if not callback:
            click.secho(f"[ERROR] Action {action_key!r} is not registered.", fg="red")
            continue

        try:
            callback()
        except SystemExit:
            pass
        except (click.Abort, EOFError, KeyboardInterrupt):
            click.secho("[WARN] Action cancelled.", fg="yellow")
