"""Tests for ``pulseops.core.config`` (ARCHITECTURE §13)."""

from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from pulseops.core.config import Settings, get_settings, normalize_database_url
from pulseops.core.errors import ConfigurationError


def _settings(**values: object) -> Settings:
    """Build settings from explicit values only (no ``.env``)."""
    return Settings(_env_file=None, **values)


def test_defaults_match_the_architecture_table():
    settings = _settings()

    assert settings.env == "dev"
    assert settings.database_url == "sqlite+aiosqlite:///./pulseops.db"
    assert settings.db_echo is False
    assert settings.log_level == "INFO"
    assert settings.log_json is False
    assert settings.api_host == "127.0.0.1"
    assert settings.api_port == 8000
    assert settings.api_token is None
    assert settings.embedded_worker is False
    assert settings.max_concurrent_probes == 20
    assert settings.probe_retries == 1
    assert settings.probe_retry_backoff_seconds == 0.5
    assert settings.probe_max_body_bytes == 1_048_576
    assert settings.reconcile_interval_seconds == 15
    assert settings.manual_probe_cooldown_seconds == 30
    assert settings.retention_days == 30
    assert settings.audit_retention_days == 30
    assert settings.audit_max_upload_bytes == 52_428_800
    assert settings.audit_max_reject_ratio == 0.2
    assert settings.audit_top_n == 10
    assert settings.watch_paths == ""
    assert settings.watch_interval_seconds == 5
    assert settings.alert_webhook_url.get_secret_value() == ""


def test_env_var_beats_dotenv_which_beats_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / ".env").write_text(
        "PULSEOPS_API_PORT=9000\nPULSEOPS_LOG_LEVEL=WARNING\nPOSTGRES_PASSWORD=unrelated\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PULSEOPS_API_PORT", "9100")

    settings = Settings()

    assert settings.api_port == 9100  # environment variable wins over .env
    assert settings.log_level == "WARNING"  # .env wins over the default
    assert settings.retention_days == 30  # default when neither sets it


def test_log_json_defaults_to_true_only_in_prod():
    assert _settings(env="prod").log_json is True
    assert _settings(env="test").log_json is False
    assert _settings(env="prod", log_json=False).log_json is False
    assert _settings(env="dev", log_json=True).log_json is True


def test_log_json_default_follows_env_from_the_environment(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PULSEOPS_ENV", "prod")

    assert _settings().log_json is True


@pytest.mark.parametrize(
    ("raw", "normalised"),
    [
        ("postgresql://user:pw@db:5432/pulseops", "postgresql+asyncpg://user:pw@db:5432/pulseops"),
        (
            "postgresql+asyncpg://user:pw@db/pulseops?ssl=require",
            "postgresql+asyncpg://user:pw@db/pulseops?ssl=require",
        ),
        ("postgresql://localhost/pulseops", "postgresql+asyncpg://localhost/pulseops"),
        ("POSTGRESQL://localhost/pulseops", "postgresql+asyncpg://localhost/pulseops"),
        ("sqlite:///./pulseops.db", "sqlite+aiosqlite:///./pulseops.db"),
        (
            "sqlite:////var/lib/pulseops/pulseops.db",
            "sqlite+aiosqlite:////var/lib/pulseops/pulseops.db",
        ),
        ("sqlite+aiosqlite:///./pulseops.db", "sqlite+aiosqlite:///./pulseops.db"),
        ("sqlite://", "sqlite+aiosqlite://"),
    ],
)
def test_database_url_is_normalised_to_an_async_driver(raw: str, normalised: str):
    assert _settings(database_url=raw).database_url == normalised
    assert normalize_database_url(raw) == normalised


@pytest.mark.parametrize(
    "raw",
    [
        "mysql://user:s3cret@db/pulseops",
        "mysql+aiomysql://user:s3cret@db/pulseops",
        "postgresql+psycopg2://user:s3cret@db/pulseops",
        "postgres://user:s3cret@db/pulseops",
        "oracle://db",
        "pulseops.db",
        "",
    ],
)
def test_unsupported_database_url_raises_configuration_error(raw: str):
    with pytest.raises(ConfigurationError, match="Unsupported database URL scheme") as caught:
        _settings(database_url=raw)

    assert "s3cret" not in caught.value.detail
    assert caught.value.exit_code == 78


def test_get_settings_raises_configuration_error_for_mysql_url(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", "mysql://root:s3cret@db/pulseops")

    with pytest.raises(ConfigurationError) as caught:
        get_settings()

    assert "'mysql'" in caught.value.detail
    assert "s3cret" not in caught.value.detail


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("env", "staging"),
        ("log_level", "LOUD"),
        ("api_port", 0),
        ("api_port", 65536),
        ("max_concurrent_probes", 0),
        ("max_concurrent_probes", 501),
        ("probe_retries", -1),
        ("probe_retries", 4),
        ("probe_retry_backoff_seconds", -0.1),
        ("probe_max_body_bytes", 0),
        ("reconcile_interval_seconds", 4),
        ("reconcile_interval_seconds", 301),
        ("manual_probe_cooldown_seconds", -1),
        ("manual_probe_cooldown_seconds", 3601),
        ("retention_days", 0),
        ("retention_days", 3651),
        ("audit_retention_days", 0),
        ("audit_retention_days", 3651),
        ("audit_max_upload_bytes", 0),
        ("audit_max_reject_ratio", -0.01),
        ("audit_max_reject_ratio", 1.01),
        ("audit_top_n", 0),
        ("audit_top_n", 101),
        ("watch_interval_seconds", 0),
        ("watch_interval_seconds", 3601),
    ],
)
def test_out_of_range_values_are_rejected(field: str, value: object):
    with pytest.raises(ValidationError) as caught:
        _settings(**{field: value})

    assert [error["loc"] for error in caught.value.errors()] == [(field,)]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("env", "test"),
        ("max_concurrent_probes", 1),
        ("max_concurrent_probes", 500),
        ("probe_retries", 0),
        ("probe_retries", 3),
        ("reconcile_interval_seconds", 5),
        ("reconcile_interval_seconds", 300),
        ("manual_probe_cooldown_seconds", 0),
        ("manual_probe_cooldown_seconds", 3600),
        ("retention_days", 1),
        ("retention_days", 3650),
        ("audit_retention_days", 1),
        ("audit_retention_days", 3650),
        ("audit_max_reject_ratio", 0.0),
        ("audit_max_reject_ratio", 1.0),
        ("audit_top_n", 1),
        ("audit_top_n", 100),
        ("watch_interval_seconds", 1),
        ("watch_interval_seconds", 3600),
    ],
)
def test_boundary_values_are_accepted(field: str, value: object):
    assert getattr(_settings(**{field: value}), field) == value


def test_get_settings_wraps_validation_errors_without_echoing_input(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("PULSEOPS_RETENTION_DAYS", "0")
    monkeypatch.setenv("PULSEOPS_AUDIT_TOP_N", "999")

    with pytest.raises(ConfigurationError) as caught:
        get_settings()

    detail = caught.value.detail
    assert detail.startswith("Invalid settings: ")
    assert "retention_days" in detail
    assert "audit_top_n" in detail
    assert "999" not in detail
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__ is True


def test_log_level_is_case_insensitive():
    assert _settings(log_level=" debug ").log_level == "DEBUG"


def test_api_token_is_a_secret():
    settings = _settings(api_token="tok-0123456789")

    assert isinstance(settings.api_token, SecretStr)
    assert settings.api_token.get_secret_value() == "tok-0123456789"
    assert "tok-0123456789" not in repr(settings)
    assert "tok-0123456789" not in str(settings)


@pytest.mark.parametrize("blank", ["", "   "])
def test_blank_api_token_means_no_token(monkeypatch: pytest.MonkeyPatch, blank: str):
    monkeypatch.setenv("PULSEOPS_API_TOKEN", blank)

    assert _settings().api_token is None


def test_settings_are_immutable():
    settings = _settings()

    with pytest.raises(ValidationError):
        settings.api_port = 1  # type: ignore[misc]  # the frozen model must reject writes


def test_get_settings_is_cached(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)

    first = get_settings()
    monkeypatch.setenv("PULSEOPS_API_PORT", "9999")

    assert get_settings() is first
    assert get_settings().api_port == 8000
    get_settings.cache_clear()
    assert get_settings().api_port == 9999


@pytest.mark.parametrize(
    ("url", "masked"),
    [
        (
            "postgresql://pulseops:s3cret@db:5432/pulseops",
            "postgresql+asyncpg://pulseops:***@db:5432/pulseops",
        ),
        ("postgresql://pulseops@db/pulseops", "postgresql+asyncpg://pulseops@db/pulseops"),
        ("sqlite:///./pulseops.db", "sqlite+aiosqlite:///./pulseops.db"),
    ],
)
def test_masked_database_url_hides_the_password(url: str, masked: str):
    settings = _settings(database_url=url)

    assert settings.masked_database_url() == masked
    assert "s3cret" not in settings.masked_database_url()


def test_watch_paths_are_read_raw_from_the_environment(monkeypatch: pytest.MonkeyPatch):
    raw = r"/var/log/nginx/access.log:nginx_combined:edge, C:\logs\app.jsonl:jsonl"
    monkeypatch.setenv("PULSEOPS_WATCH_PATHS", raw)
    monkeypatch.setenv("PULSEOPS_WATCH_INTERVAL_SECONDS", "30")

    settings = Settings(_env_file=None)

    assert settings.watch_paths == raw
    assert settings.watch_interval_seconds == 30


# --- PULSEOPS_ALERT_WEBHOOK_URL (§8.6, §13) ----------------------------------------------------

WEBHOOK = "https://discord.com/api/webhooks/123/secret-token-value"


@pytest.mark.parametrize(
    "url",
    [
        WEBHOOK,
        "https://hooks.slack.com/services/T0/B0/xyz",
        "http://alerts.internal:8080/pulseops?key=abc",
        "HTTPS://Example.COM/hook",
        "http://[::1]:9000/hook",
    ],
)
def test_alert_webhook_url_accepts_http_and_https_urls(url: str):
    assert _settings(alert_webhook_url=url).alert_webhook_url.get_secret_value() == url


def test_alert_webhook_url_is_stripped_and_read_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("PULSEOPS_ALERT_WEBHOOK_URL", f"  {WEBHOOK}  ")

    assert _settings().alert_webhook_url.get_secret_value() == WEBHOOK


@pytest.mark.parametrize("blank", ["", "   "])
def test_blank_alert_webhook_url_disables_alerts(monkeypatch: pytest.MonkeyPatch, blank: str):
    monkeypatch.setenv("PULSEOPS_ALERT_WEBHOOK_URL", blank)

    assert _settings().alert_webhook_url.get_secret_value() == ""


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("ftp://files.example.com/hook", "http or https"),
        ("discord.com/api/webhooks/1/x", "http or https"),
        ("javascript:alert(1)", "http or https"),
        ("https://", "must include a host"),
        ("https:///path-only", "must include a host"),
        ("https://user:pass@example.com/hook", "user info"),
        ("https://token@example.com/hook", "user info"),
        ("https://example.com:99999/hook", "not a valid URL"),
        ("https://example.com/a b", "whitespace"),
        ("https://example.com/\x00", "control characters"),
    ],
)
def test_alert_webhook_url_rejects_invalid_urls(url: str, reason: str):
    with pytest.raises(ValidationError, match=reason):
        _settings(alert_webhook_url=url)


def test_alert_webhook_url_is_a_secret():
    settings = _settings(alert_webhook_url=WEBHOOK)

    assert isinstance(settings.alert_webhook_url, SecretStr)
    assert "secret-token-value" not in repr(settings)
    assert "secret-token-value" not in str(settings)


def test_invalid_alert_webhook_url_fails_without_echoing_it(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PULSEOPS_ALERT_WEBHOOK_URL", "ftp://u:secret-token-value@example.com/")

    with pytest.raises(ConfigurationError) as caught:
        get_settings()

    assert "alert_webhook_url" in caught.value.detail
    assert "secret-token-value" not in caught.value.detail
    assert caught.value.exit_code == 78
