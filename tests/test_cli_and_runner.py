from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner
import pytest

from eclipsec_cli import api, cli, config, guide, runner


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ECLIPSEC_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ECLIPSEC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("ECLIPSEC_API_URL", raising=False)
    monkeypatch.delenv("ECLIPSEC_TOKEN", raising=False)
    yield


def test_cli_predefined_commands_catalog_and_filter() -> None:
    cli_runner = CliRunner()

    res_root = cli_runner.invoke(cli.main, [])
    assert res_root.exit_code == 0
    assert "EclipSec CTF CLI - Predefined Commands" in res_root.output
    assert "Quickstart CTF Workflow:" in res_root.output
    assert "eclipsec start <id|slug>" in res_root.output

    res_filtered = cli_runner.invoke(cli.main, ["commands", "--category", "challenge"])
    assert res_filtered.exit_code == 0
    assert "[CHALLENGE]" in res_filtered.output
    assert "[CONFIG]" not in res_filtered.output

    res_bad_cat = cli_runner.invoke(cli.main, ["commands", "--category", "unknown"])
    assert res_bad_cat.exit_code == 1
    assert "[ERROR]" in res_bad_cat.output


def test_cli_config_and_auth_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    cli_runner = CliRunner()

    res_bad = cli_runner.invoke(cli.main, ["config", "set-url", "javascript:alert(1)"])
    assert res_bad.exit_code == 1
    assert "[ERROR]" in res_bad.output

    res_ok = cli_runner.invoke(
        cli.main, ["config", "set-url", "https://api.ctf-academia.example.com"]
    )
    assert res_ok.exit_code == 0
    assert "[OK]" in res_ok.output

    monkeypatch.setattr(
        api,
        "register",
        lambda **kwargs: {"username": kwargs["username"]},
    )
    res_reg = cli_runner.invoke(
        cli.main,
        ["auth", "register", "-u", "player1", "-e", "p1@example.com", "-p", "Secret123", "-n", "CL"],
    )
    assert res_reg.exit_code == 0
    assert "player1" in res_reg.output

    monkeypatch.setattr(
        api,
        "login",
        lambda u, p: {"access_token": "cli-jwt-123", "user": {"username": u}},
    )
    res_login = cli_runner.invoke(cli.main, ["login", "-u", "player1", "-p", "Secret123"])
    assert res_login.exit_code == 0
    assert config.get_token() == "cli-jwt-123"

    monkeypatch.setattr(api, "me", lambda: {"username": "player1", "score": 100, "role": "user"})
    res_whoami = cli_runner.invoke(cli.main, ["whoami"])
    assert res_whoami.exit_code == 0
    assert "player1" in res_whoami.output

    logout_called = []
    monkeypatch.setattr(api, "logout", lambda: logout_called.append(True) or {})
    res_logout = cli_runner.invoke(cli.main, ["logout"])
    assert res_logout.exit_code == 0
    assert logout_called == [True]
    assert config.get_token() is None


def test_cli_shortcuts_challenges_and_leaderboard(monkeypatch: pytest.MonkeyPatch) -> None:
    cli_runner = CliRunner()

    monkeypatch.setattr(
        api,
        "list_challenges",
        lambda category=None, difficulty=None: [
            {
                "slug": "web-001",
                "title": "Hidden in Plain Sight",
                "category": "web",
                "difficulty": "EASY",
                "points": 100,
                "is_solved": True,
                "repository": None,
            }
        ],
    )
    res_list = cli_runner.invoke(cli.main, ["list"])
    assert res_list.exit_code == 0
    assert "[X] web-001" in res_list.output

    monkeypatch.setattr(
        api,
        "get_challenge",
        lambda cid: {
            "slug": cid,
            "title": "Hidden in Plain Sight",
            "category": "web",
            "difficulty": "EASY",
            "points": 100,
            "version": "1.0",
            "is_solved": False,
            "target_url": "/web-001/",
        },
    )
    res_info = cli_runner.invoke(cli.main, ["info", "web-001"])
    assert res_info.exit_code == 0
    assert "http://localhost:8000/web-001/" in res_info.output

    monkeypatch.setattr(
        api,
        "start_instance",
        lambda cid: {
            "status": "running",
            "challenge": {"slug": cid, "target_url": "/web-001/", "repository": None, "path": None},
        },
    )
    res_start = cli_runner.invoke(cli.main, ["start", "web-001"])
    assert res_start.exit_code == 0
    assert "http://localhost:8000/web-001/" in res_start.output

    monkeypatch.setattr(
        api,
        "stop_instance",
        lambda cid: {"status": "stopped", "challenge": {"slug": cid}},
    )
    res_stop = cli_runner.invoke(cli.main, ["stop", "web-001"])
    assert res_stop.exit_code == 0
    assert "stopped" in res_stop.output

    monkeypatch.setattr(
        api,
        "submit_flag",
        lambda cid, flag: {
            "is_correct": False,
            "message": "Incorrect flag.",
        },
    )
    res_wrong = cli_runner.invoke(cli.main, ["submit", "web-001", "EclipSec{bad}"])
    assert res_wrong.exit_code == 2
    assert "[FAIL]" in res_wrong.output

    monkeypatch.setattr(
        api,
        "get_leaderboard",
        lambda limit=20: {
            "total_players": 1,
            "leaderboard": [
                {"rank": 1, "username": "player1", "nationality": "CL", "solves_count": 3, "score": 300}
            ],
        },
    )
    res_lb = cli_runner.invoke(cli.main, ["leaderboard", "--limit", "5"])
    assert res_lb.exit_code == 0
    assert "player1" in res_lb.output
    assert "300 pts" in res_lb.output


def test_cli_completion_scripts_and_interactive_menu(monkeypatch: pytest.MonkeyPatch) -> None:
    cli_runner = CliRunner()

    for shell_name, marker in (
        ("bash", "complete -F _eclipsec_completions eclipsec"),
        ("zsh", "#compdef eclipsec"),
        ("powershell", "Register-ArgumentCompleter -Native -CommandName eclipsec"),
    ):
        res = cli_runner.invoke(cli.main, ["completion", shell_name])
        assert res.exit_code == 0
        assert marker in res.output

    res_bad = cli_runner.invoke(cli.main, ["completion", "fish"])
    assert res_bad.exit_code == 1
    assert "[ERROR]" in res_bad.output

    monkeypatch.setattr(
        api,
        "list_challenges",
        lambda category=None, difficulty=None: [
            {
                "slug": "web-001",
                "title": "Hidden in Plain Sight",
                "category": "web",
                "difficulty": "EASY",
                "points": 100,
                "is_solved": False,
                "repository": None,
            }
        ],
    )
    monkeypatch.setattr(
        api,
        "submit_flag",
        lambda cid, flag: {"is_correct": False, "message": "Incorrect flag."},
    )

    # Choose option 6 (list, blank filters), option 9 (wrong flag, survives loop), invalid 99, then 0 (exit)
    res_menu = cli_runner.invoke(
        cli.main,
        ["menu"],
        input="6\n\n\n9\nweb-001\nEclipSec{bad}\n99\n0\n",
    )
    assert res_menu.exit_code == 0
    assert "EclipSec CLI - Interactive Menu" in res_menu.output
    assert "web-001" in res_menu.output
    assert "[FAIL]" in res_menu.output
    assert "Invalid option" in res_menu.output
    assert "Exiting EclipSec CLI." in res_menu.output


def test_guide_preset_categories_cover_valid_categories() -> None:
    present_categories = {preset.category for preset in guide.COMMAND_PRESETS}
    assert present_categories == set(guide.VALID_CATEGORIES)


def test_runner_up_and_down(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    invoked = []
    monkeypatch.setattr(runner.shutil, "which", lambda name: "docker")
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda cmd, cwd=None: invoked.append((cmd, cwd)) or SimpleNamespace(returncode=0),
    )

    runner.up(tmp_path)
    runner.down(tmp_path)

    assert invoked[0][0] == ["docker", "compose", "up", "--build", "-d"]
    assert invoked[1][0] == ["docker", "compose", "down"]
