"""Tests for ``pulseops serve`` (ARCHITECTURE §3, §11, §15), with ``uvicorn.run`` patched."""

from pathlib import Path

import pytest
from fastapi import FastAPI
from typer.testing import CliRunner

from pulseops.cli.commands.serve import APP_FACTORY, is_loopback
from pulseops.cli.main import app

type RunCall = tuple[tuple[object, ...], dict[str, object]]


@pytest.fixture
def runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliRunner:
    """A runner on a fresh SQLite file, away from any developer ``.env``."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", f"sqlite:///{(tmp_path / 'serve.db').as_posix()}")
    return CliRunner()


@pytest.fixture
def runs(monkeypatch: pytest.MonkeyPatch) -> list[RunCall]:
    """Record ``uvicorn.run`` calls instead of starting a server."""
    calls: list[RunCall] = []

    def fake_run(*args: object, **kwargs: object) -> None:
        calls.append((args, kwargs))

    monkeypatch.setattr("uvicorn.run", fake_run)
    return calls


def served_app(runs: list[RunCall]) -> FastAPI:
    """The app object of the single recorded ``uvicorn.run`` call."""
    [(args, _)] = runs
    [application] = args
    assert isinstance(application, FastAPI)
    return application


def test_serve_defaults_to_the_configured_loopback_host_and_port(
    runner: CliRunner, runs: list[RunCall]
):
    result = runner.invoke(app, ["serve"])

    assert result.exit_code == 0, result.output
    [(_, kwargs)] = runs
    assert kwargs == {"host": "127.0.0.1", "port": 8000, "log_config": None}
    assert not served_app(runs).state.settings.embedded_worker


def test_serve_takes_host_and_port_from_settings_and_flags(
    runner: CliRunner, runs: list[RunCall], monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("PULSEOPS_API_PORT", "9000")

    runner.invoke(app, ["serve"])
    runner.invoke(app, ["serve", "--host", "::1", "--port", "8123"])

    assert [(kw["host"], kw["port"]) for _, kw in runs] == [("127.0.0.1", 9000), ("::1", 8123)]


def test_serve_refuses_a_non_loopback_host_without_a_token(runner: CliRunner, runs: list[RunCall]):
    result = runner.invoke(app, ["serve", "--host", "0.0.0.0"])  # noqa: S104 - the refused bind

    assert result.exit_code == 78, result.output
    assert "Refusing to bind '0.0.0.0' without PULSEOPS_API_TOKEN" in result.stderr
    assert "--insecure-no-auth" in result.stderr
    assert "(configuration_error)" in result.stderr
    assert runs == []


def test_serve_binds_a_non_loopback_host_when_a_token_is_set(
    runner: CliRunner, runs: list[RunCall], monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("PULSEOPS_API_TOKEN", "a-real-token")

    result = runner.invoke(app, ["serve", "--host", "0.0.0.0"])  # noqa: S104 - token is set

    assert result.exit_code == 0, result.output
    assert runs[0][1]["host"] == "0.0.0.0"  # noqa: S104 - asserting the bind address
    assert served_app(runs).state.settings.api_token is not None
    assert "Warning" not in result.stderr


def test_insecure_no_auth_allows_a_non_loopback_host_with_a_warning(
    runner: CliRunner, runs: list[RunCall]
):
    result = runner.invoke(app, ["serve", "--host", "10.0.0.5", "--insecure-no-auth"])

    assert result.exit_code == 0, result.output
    assert runs[0][1]["host"] == "10.0.0.5"
    assert "without authentication (--insecure-no-auth)" in result.stderr


def test_embedded_worker_flag_enables_the_worker_in_the_app(runner: CliRunner, runs: list[RunCall]):
    result = runner.invoke(app, ["serve", "--embedded-worker"])

    assert result.exit_code == 0, result.output
    assert served_app(runs).state.settings.embedded_worker


@pytest.mark.parametrize(
    ("args", "env"),
    [
        (["--embedded-worker", "--workers", "2"], {}),
        (["--workers", "4"], {"PULSEOPS_EMBEDDED_WORKER": "true"}),
    ],
)
def test_serve_refuses_the_embedded_worker_with_more_than_one_process(
    runner: CliRunner,
    runs: list[RunCall],
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    env: dict[str, str],
):
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    result = runner.invoke(app, ["serve", *args])

    assert result.exit_code == 78, result.output
    assert "The embedded worker needs a single API process" in result.stderr
    assert runs == []


def test_multiple_workers_run_the_app_factory_by_import_string(
    runner: CliRunner, runs: list[RunCall]
):
    result = runner.invoke(app, ["serve", "--workers", "3"])

    assert result.exit_code == 0, result.output
    assert runs == [
        (
            (APP_FACTORY,),
            {
                "factory": True,
                "host": "127.0.0.1",
                "port": 8000,
                "workers": 3,
                "log_config": None,
            },
        )
    ]


@pytest.mark.parametrize("args", [["--workers", "0"], ["--port", "0"], ["--port", "70000"]])
def test_out_of_range_options_are_usage_errors(
    runner: CliRunner, runs: list[RunCall], args: list[str]
):
    result = runner.invoke(app, ["serve", *args])

    assert result.exit_code == 2
    assert runs == []


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("127.8.9.10", True),
        ("::1", True),
        ("[::1]", True),
        ("localhost", True),
        ("LOCALHOST", True),
        ("0.0.0.0", False),  # noqa: S104 - a non-loopback example
        ("::", False),
        ("192.168.1.10", False),
        ("api.example.test", False),
    ],
)
def test_is_loopback(host: str, expected: bool):
    assert is_loopback(host) is expected


def test_help_lists_the_serve_command(runner: CliRunner):
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "serve" in result.stdout
