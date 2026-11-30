
import json
from src.parser import parse_logs


def test_parse_success_and_failure(tmp_path):
    records = [
        {
            "__REALTIME_TIMESTAMP": "1796057700000000",
            "MESSAGE": "Accepted password for sshtest from 127.0.0.1 port 53352 ssh2"
        },
        {
            "__REALTIME_TIMESTAMP": "1796057760000000",
            "MESSAGE": "Failed password for sshtest from 127.0.0.1 port 42616 ssh2"
        }
    ]

    log_file = tmp_path / "ssh_journal.jsonl"
    log_file.write_text(
        "\n".join(json.dumps(record) for record in records),
        encoding="utf-8"
    )

    events = parse_logs(str(log_file))

    assert len(events) == 2
    assert events[0]["event_type"] == "login_success"
    assert events[1]["event_type"] == "login_failure"


def test_normalized_fields(tmp_path):
    record = {
        "__REALTIME_TIMESTAMP": "1796057700000000",
        "MESSAGE": "Failed password for sshtest from 127.0.0.1 port 42616 ssh2"
    }

    log_file = tmp_path / "ssh_journal.jsonl"
    log_file.write_text(json.dumps(record), encoding="utf-8")

    events = parse_logs(str(log_file))

    required_fields = {
        "timestamp", "source_ip", "username",
        "event_type", "severity", "message"
    }

    assert required_fields.issubset(events[0].keys())
    assert events[0]["source_ip"] == "127.0.0.1"
    assert events[0]["username"] == "sshtest"
import pytest


def test_invalid_json_raises_error(tmp_path):
    log_file = tmp_path / "invalid.jsonl"
    log_file.write_text(
    "INVALID JSON",
    encoding="utf-8"
)

    with pytest.raises(ValueError, match="Invalid JSON"):
        parse_logs(str(log_file))
