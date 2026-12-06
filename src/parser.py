
import json
import re
from pathlib import Path
from datetime import datetime, timezone

REQUIRED_FIELDS = {
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "severity",
    "message"
}


def normalize_timestamp(raw_timestamp):
    timestamp = datetime.fromtimestamp(
        int(raw_timestamp) / 1_000_000,
        tz=timezone.utc
    )
    return timestamp.isoformat().replace("+00:00", "Z")


def parse_journal_event(record, line_number):
    message = record.get("MESSAGE", "")

    if not isinstance(message, str):
        return None

    if "Failed password" in message:
        event_type = "login_failure"
        severity = "MEDIUM"

    elif "Accepted password" in message:
        event_type = "login_success"
        severity = "LOW"

    else:
        return None

    ip_match = re.search(
        r"from ([0-9a-fA-F:.]+) port \d+",
        message
    )

    user_match = re.search(
        r"(?:Failed password for (?:invalid user )?|"
        r"Accepted password for )([^\s]+)",
        message
    )

    if not user_match:
        user_match = re.search(
            r"password check failed for user \(([^)]+)\)",
            message
        )

    raw_timestamp = record.get("__REALTIME_TIMESTAMP")

    if raw_timestamp is None:
        raise ValueError(
            f"Missing journal timestamp on line {line_number}"
        )

    return {
        "timestamp": normalize_timestamp(raw_timestamp),
        "source_ip": ip_match.group(1) if ip_match else "unknown",
        "username": user_match.group(1) if user_match else "unknown",
        "event_type": event_type,
        "severity": severity,
        "message": message
    }


def parse_logs(file_path: str) -> list[dict]:
    events = []

    with Path(file_path).open(
        "r", encoding="utf-8"
    ) as file:

        for line_number, line in enumerate(file, 1):

            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number}"
                ) from error

            if not isinstance(record, dict):
                raise ValueError(
                    f"Invalid event on line {line_number}"
                )

            # Already-normalized event
            if REQUIRED_FIELDS.issubset(record.keys()):
                events.append(record)
                continue

            # Raw systemd journal event
            event = parse_journal_event(record, line_number)

            if event is not None:
                events.append(event)
                continue

            # Reject incomplete normalized records
            if any(field in record for field in REQUIRED_FIELDS):
                missing = REQUIRED_FIELDS - record.keys()
                raise ValueError(
                    f"Missing fields on line {line_number}: "
                    f"{sorted(missing)}"
                )

    return events
