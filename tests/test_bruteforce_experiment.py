from datetime import datetime, timedelta, timezone
from collections import defaultdict

from src.parser import parse_logs


def test_five_failures_from_same_ip():
    events = parse_logs("data/ssh_bruteforce.jsonl")

    failures = [
        event for event in events
        if event["event_type"] == "login_failure"
    ]

    groups = defaultdict(list)

    for event in failures:
        groups[event["source_ip"]].append(
            datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            )
        )

    detected = False

    for timestamps in groups.values():
        timestamps.sort()

        for start in timestamps:
            count = sum(
                start <= timestamp <= start + timedelta(minutes=5)
                for timestamp in timestamps
            )

            if count >= 5:
                detected = True

    assert detected
