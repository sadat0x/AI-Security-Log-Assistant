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


def detect_threats(events: list[dict]) -> list[dict]:
    findings = []

    for index, event in enumerate(events, 1):
        event_type = event["event_type"]

        if event_type not in DETECTION_RULES:
            continue

        severity, description = DETECTION_RULES[event_type]

        findings.append({
            "event_id": f"EVT-{index:03d}",
            "event_type": event_type,
            "source_ip": event["source_ip"],
            "username": event["username"],
            "threat_detected": True,
            "threat_type": event_type,
            "severity": severity,
            "confidence": 1.0,
            "description": description
        })

    return findings
