
import json
import re
from datetime import datetime, timezone


def parse_logs(file_path: str) -> list[dict]:
    """Parse Kali SSH journal JSONL into normalized events."""

    events = []

    with open(file_path, "r", encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON on line {line_number}: {exc}"
                ) from exc

            message = record.get("MESSAGE", "")
            if not isinstance(message, str):
                continue

            # Ignore service messages and unrelated SSH events.
            if "Failed password" in message:
                event_type = "login_failure"
                severity = "MEDIUM"

            elif "Accepted password" in message:
                event_type = "login_success"
                severity = "LOW"

            else:
                continue

            # Extract source IP and username.
            ip_match = re.search(
                r"from ([0-9a-fA-F:.]+) port \d+",
                message
            )

            user_match = re.search(
                r"(?:for (?:invalid user )?|user=)([^\s]+)",
                message
            )

            # Convert systemd journal microseconds to UTC.
            raw_timestamp = record.get("__REALTIME_TIMESTAMP")

            if raw_timestamp:
                timestamp = datetime.fromtimestamp(
                    int(raw_timestamp) / 1_000_000,
                    tz=timezone.utc
                ).isoformat().replace("+00:00", "Z")
            else:
                raise ValueError(
                    f"Missing timestamp on line {line_number}"
                )

            events.append({
                "timestamp": timestamp,
                "source_ip": (
                    ip_match.group(1) if ip_match else "unknown"
                ),
                "username": (
                    user_match.group(1) if user_match else "unknown"
                ),
                "event_type": event_type,
                "severity": severity,
                "message": message
            })

    return events


