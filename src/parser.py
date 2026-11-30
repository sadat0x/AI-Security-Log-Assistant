import json
from pathlib import Path

REQUIRED_FIELDS = {
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "severity",
    "message"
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
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number}"
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    f"Invalid event on line {line_number}"
                )

            missing = REQUIRED_FIELDS - event.keys()

            if missing:
                raise ValueError(
                    f"Missing fields on line "
                    f"{line_number}: {sorted(missing)}"
                )

            events.append(event)

    return events
