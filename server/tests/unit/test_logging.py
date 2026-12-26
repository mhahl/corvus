from __future__ import annotations

import json
import logging

import structlog

from corvus import gunicorn_conf
from corvus.audit.logger import (
    configure_logging,
    describe_db_target,
    get_logger,
    normalize_log_format,
    normalize_log_level,
    redact_sensitive_dict,
)


def test_normalize_log_level_and_format():
    assert normalize_log_level("debug") == ("DEBUG", logging.DEBUG)
    assert normalize_log_level("warn") == ("WARNING", logging.WARNING)
    assert normalize_log_level("invalid-level") == ("INFO", logging.INFO)

    assert normalize_log_format("json") == "json"
    assert normalize_log_format("console") == "console"
    assert normalize_log_format("text") == "console"
    assert normalize_log_format("unknown") == "json"


def test_describe_db_target_never_exposes_credentials():
    info = describe_db_target("postgresql+psycopg://corvus_app:super-secret-pw@pg-primary.internal:5433/corvus_prod")
    assert info == {
        "db_host": "pg-primary.internal",
        "db_port": 5433,
        "db_name": "corvus_prod",
        "db_user": "corvus_app",
    }
    assert "super-secret-pw" not in json.dumps(info)


def test_redact_sensitive_dict_preserves_safe_operational_keys():
    sample = {
        "token_prefix": "a1b2c3d4",
        "active_key_version": 2,
        "loaded_key_versions": [1, 2],
        "require_proxy_secret": True,
        "auth_method": "pat",
        "proxy_secret": "raw-proxy-value",
        "master_key": "raw-master-key",
        "note": "leaked corvus_pat_12345678_abcdef and corvus_ma_87654321_xyz",
    }
    cleaned = redact_sensitive_dict(sample)
    assert cleaned["token_prefix"] == "a1b2c3d4"
    assert cleaned["active_key_version"] == 2
    assert cleaned["loaded_key_versions"] == [1, 2]
    assert cleaned["require_proxy_secret"] is True
    assert cleaned["auth_method"] == "pat"
    assert cleaned["proxy_secret"] == "[REDACTED]"
    assert cleaned["master_key"] == "[REDACTED]"
    assert "abcdef" not in cleaned["note"]
    assert "xyz" not in cleaned["note"]
    assert "corvus_pat_[REDACTED]" in cleaned["note"]
    assert "corvus_ma_[REDACTED]" in cleaned["note"]


def test_configure_logging_json_format_request_id_and_idempotency(capsys):
    configure_logging("DEBUG", "json")
    configure_logging("DEBUG", "json")
    assert len(logging.getLogger().handlers) == 1
    capsys.readouterr()

    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(request_id="req-abc-123")
    try:
        get_logger("corvus.test").info(
            "sample_event",
            active_key_version=1,
            status="ok",
        )
    finally:
        structlog.contextvars.clear_contextvars()

    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 1
    record = json.loads(out[0])
    assert record["event"] == "sample_event"
    assert record["logger"] == "corvus.test"
    assert record["level"] == "info"
    assert record["request_id"] == "req-abc-123"
    assert record["active_key_version"] == 1
    assert record["status"] == "ok"
    assert "timestamp" in record


def test_configure_logging_console_format(capsys):
    configure_logging("INFO", "console")
    capsys.readouterr()

    get_logger("corvus.console_test").info("hello_console", status=200)
    out = capsys.readouterr().out
    assert "hello_console" in out
    assert "corvus.console_test" in out
    assert "status=200" in out


def test_gunicorn_conf_exposes_structured_logging():
    assert gunicorn_conf.bind
    assert gunicorn_conf.workers >= 1
    assert gunicorn_conf.threads >= 1
    assert "gunicorn.error" in gunicorn_conf.logconfig_dict["loggers"]
    assert gunicorn_conf.logconfig_dict["formatters"]["corvus"]["()"] is structlog.stdlib.ProcessorFormatter
