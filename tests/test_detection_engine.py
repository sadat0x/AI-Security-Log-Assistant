from src.detection_engine import detect_threats


def make_event(event_type):
    return {
        "timestamp": "2026-11-30T10:00:00Z",
        "source_ip": "192.0.2.10",
        "username": "test_user",
        "event_type": event_type,
        "severity": "LOW",
        "message": "Synthetic test event"
    }


def test_normal_login():
    events = [make_event("login_success")]
    assert detect_threats(events) == []


def test_suspicious_login():
    events = [make_event("suspicious_login")]
    findings = detect_threats(events)

    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert findings[0]["threat_detected"] is True


def test_privilege_escalation():
    events = [make_event("privilege_escalation")]
    findings = detect_threats(events)

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_suspicious_process():
    events = [
        make_event("suspicious_process_execution")
    ]
    findings = detect_threats(events)

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_empty_events():
    assert detect_threats([]) == []


def test_multiple_events():
    events = [
        make_event("login_success"),
        make_event("suspicious_login"),
        make_event("privilege_escalation"),
        make_event("suspicious_process_execution")
    ]

    findings = detect_threats(events)

    assert len(findings) == 3
