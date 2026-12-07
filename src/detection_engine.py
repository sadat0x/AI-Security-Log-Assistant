
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone


DETECTION_RULES = {
    "suspicious_login": (
        "MEDIUM",
        "Suspicious login requires review."
    ),
    "privilege_escalation": (
        "HIGH",
        "Unexpected privilege change requires review."
    ),
    "suspicious_process_execution": (
        "HIGH",
        "Suspicious process activity requires review."
    )
}

REQUIRED_EVENT_FIELDS = (
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "severity",
    "message"
)

def normalize_timestamp(value):
    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)
def validate_event(event, index):
    if not isinstance(event, dict):
        raise ValueError(f"Event {index} must be a dictionary.")

    for field in REQUIRED_EVENT_FIELDS:
        if field not in event:
            raise ValueError(
                f"Event {index}: missing required field '{field}'."
            )

        if not isinstance(event[field], str) or not event[field].strip():
            raise ValueError(
                f"Event {index}: invalid value for field '{field}'."
            )

    try:
        normalize_timestamp(event["timestamp"])
    except ValueError as exc:
        raise ValueError(
            f"Event {index}: invalid timestamp."
        ) from exc


def create_finding(
    index, event, threat_type, severity,
    description, confidence, evidence, mitre_attack=None
):
    return {
        "event_id": f"EVT-{index:03d}",
        "event_type": event["event_type"],
        "source_ip": event["source_ip"],
        "username": event["username"],
        "threat_detected": True,
        "threat_type": threat_type,
        "severity": severity,
        "confidence": confidence,
        "description": description,
        "timestamp": event["timestamp"],
        "evidence": evidence,
        "mitre_attack": mitre_attack
    }


def detect_threats(
    events: list[dict],
    brute_force_threshold: int = 5,
    spray_threshold: int = 5,
    window_minutes: int = 5
) -> list[dict]:

    if min(brute_force_threshold, spray_threshold) < 2:
        raise ValueError("Thresholds must be at least 2.")

    if window_minutes <= 0:
        raise ValueError("Time window must be positive.")
    for index, event in enumerate(events, 1):
        validate_event(event, index)
    findings = []
    failures = defaultdict(deque)
    account_failures = defaultdict(deque)
    window = timedelta(minutes=window_minutes)

    ordered_events = sorted(
        enumerate(events, 1),
        key=lambda item: normalize_timestamp(
            item[1]["timestamp"]
        )
    )

    for index, event in ordered_events:
        timestamp = normalize_timestamp(
            event["timestamp"]
        )

        event_type = event["event_type"]
        source_ip = event["source_ip"]

        # Preserve the original detection rules.
        if event_type in DETECTION_RULES:
            severity, description = DETECTION_RULES[event_type]

            findings.append(create_finding(
                index, event, event_type,
                severity, description, 1.0,
                [event.copy()]
            ))

        history = failures[source_ip]
        account_key = (source_ip, event["username"])
        account_history = account_failures[account_key]

        while account_history and timestamp - account_history[0][0] > window:
            account_history.popleft()

        # Remove failures outside the rolling time window.
        while history and timestamp - history[0][0] > window:
            history.popleft()

        if event_type == "login_failure":

            previous_count = len(history)
            previous_users = {
                record["username"]
                for _, record in history
            }

            history.append((timestamp, event))
            account_history.append((timestamp, event))

            failure_count = len(history)
            usernames = {
                record["username"]
                for _, record in history
            }

            account_evidence = [
                record.copy() for _, record in account_history
            ]

            ip_evidence = [
                record.copy() for _, record in history
            ]

            #Rule 1: Possible brute-force activity.
            previous_account_count = len(account_history) - 1
            account_failure_count = len(account_history)

            if previous_account_count < brute_force_threshold <= account_failure_count:

                mitre = None

                if account_failure_count >= brute_force_threshold:
                    mitre = {
                        "technique_id": "T1110.001",
                        "technique_name": "Password Guessing"
                    }

                findings.append(create_finding(
                    index,
                    event,
                    "possible_brute_force",
                    "HIGH",
                    f"{account_failure_count} failed login attempts "
                    f"from {source_ip} within "
                    f"{window_minutes} minutes.",
                    0.85,
                    account_evidence,
                    mitre
                ))

            # Rule 2: Possible password spraying.
            if len(previous_users) < spray_threshold <= len(usernames):

                findings.append(create_finding(
                    index,
                    event,
                    "possible_password_spraying",
                    "HIGH",
                    f"Failed authentication attempts against "
                    f"{len(usernames)} distinct usernames "
                    f"from {source_ip} within "
                    f"{window_minutes} minutes.",
                    0.80,
                    ip_evidence,
                    {
                        "technique_id": "T1110.003",
                        "technique_name": "Password Spraying"
                    }
                ))

        # Rule 3: Successful login following repeated failures.
        elif event_type == "login_success":
            matching_failures = list(account_history)

            if len(matching_failures) >= brute_force_threshold:
                evidence = [
                    record.copy()
                    for _, record in matching_failures
                ]

                evidence.append(event.copy())

                findings.append(create_finding(
                    index,
                    event,
                    "success_after_failures",
                    "HIGH",
                    f"Successful login for {event['username']} "
                    f"from {source_ip} following "
                    f"{len(matching_failures)} failed attempts within "
                    f"{window_minutes} minutes.",
                    0.90,
                    evidence
                ))

            # Reset only account-specific correlation history.
            account_failures.pop(account_key, None)

    return findings
