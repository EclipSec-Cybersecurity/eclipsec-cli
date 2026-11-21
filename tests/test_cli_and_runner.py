from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner
import pytest

from eclipsec_cli import api, cli, config, runner


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ECLIPSEC_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ECLIPSEC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("ECLIPSEC_API_URL", raising=False)
    monkeypatch.delenv("ECLIPSEC_TOKEN", raising=False)
    yield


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
        input="Secret123\n",
    )
    assert res_reg.exit_code == 0
    assert "player1" in res_reg.output

    monkeypatch.setattr(
        api,
        "login",
        lambda u, p: {"access_token": "cli-jwt-123", "user": {"username": u}},
    )
    res_login = cli_runner.invoke(
        cli.main, ["auth", "login", "-u", "player1", "-p", "Secret123"]
    )
    assert res_login.exit_code == 0
    assert config.get_token() == "cli-jwt-123"

    logout_called = []
    monkeypatch.setattr(api, "logout", lambda: logout_called.append(True) or {})
    res_logout = cli_runner.invoke(cli.main, ["auth", "logout"])
    assert res_logout.exit_code == 0
    assert logout_called == [True]
    assert config.get_token() is None


def test_cli_challenges_and_leaderboard(monkeypatch: pytest.MonkeyPatch) -> None:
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
    res_list = cli_runner.invoke(cli.main, ["challenge", "list"])
    assert res_list.exit_code == 0
    assert "[X] web-001" in res_list.output

    monkeypatch.setattr(
        api,
        "start_instance",
        lambda cid: {
            "status": "running",
            "challenge": {"slug": cid, "target_url": "/web-001/", "repository": None, "path": None},
        },
    )
    res_start = cli_runner.invoke(cli.main, ["challenge", "start", "web-001"])
    assert res_start.exit_code == 0
    assert "http://localhost:8000/web-001/" in res_start.output

    monkeypatch.setattr(
        api,
        "submit_flag",
        lambda cid, flag: {
            "is_correct": False,
            "message": "Incorrect flag.",
        },
    )
    res_wrong = cli_runner.invoke(cli.main, ["challenge", "submit", "web-001", "EclipSec{bad}"])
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
