import json
import pytest

from src.parser import parse_logs


def test_valid_log(tmp_path):
    event = {
        "timestamp": "2026-11-30T10:00:00Z",
        "source_ip": "192.0.2.10",
        "username": "test_user",
        "event_type": "login_success",
        "severity": "LOW",
        "message": "Successful login"
    }

    log_file = tmp_path / "sample.jsonl"

    log_file.write_text(
        json.dumps(event),
        encoding="utf-8"
    )

    result = parse_logs(str(log_file))

    assert len(result) == 1
    assert result[0] == event


def test_invalid_json(tmp_path):
    log_file = tmp_path / "invalid.jsonl"

    log_file.write_text(
        "invalid json",
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        parse_logs(str(log_file))


def test_missing_fields(tmp_path):
    log_file = tmp_path / "missing.jsonl"

    log_file.write_text(
        json.dumps({"username": "test_user"}),
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        parse_logs(str(log_file))


def test_empty_file(tmp_path):
    log_file = tmp_path / "empty.jsonl"

    log_file.write_text("", encoding="utf-8")

    assert parse_logs(str(log_file)) == []
