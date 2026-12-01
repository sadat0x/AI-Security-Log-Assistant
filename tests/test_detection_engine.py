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

from datetime import datetime, timedelta, timezone


def auth_event(
    minute=0,
    username="admin",
    ip="192.0.2.10",
    event_type="login_failure"
):
    event = make_event(event_type)

    timestamp = datetime(
        2026, 11, 30, 10, 0,
        tzinfo=timezone.utc
    ) + timedelta(minutes=minute)

    event.update({
        "timestamp": timestamp.isoformat(),
        "source_ip": ip,
        "username": username
    })

    return event


def threat_types(events, **settings):
    return [
        finding["threat_type"]
        for finding in detect_threats(events, **settings)
    ]


def test_brute_force_detection():
    events = [auth_event(i) for i in range(5)]
    findings = detect_threats(events)

    assert len(findings) == 1
    assert findings[0]["threat_type"] == "possible_brute_force"
    assert findings[0]["severity"] == "HIGH"
    assert len(findings[0]["evidence"]) == 5
    assert findings[0]["mitre_attack"]["technique_id"] == "T1110.001"


def test_below_brute_force_threshold():
    events = [auth_event(i) for i in range(4)]
    assert detect_threats(events) == []


def test_password_spraying():
    events = [
        auth_event(i, username=f"user{i}")
        for i in range(5)
    ]

    findings = detect_threats(events)

    spray = next(
        finding for finding in findings
        if finding["threat_type"] == "possible_password_spraying"
    )

    assert spray["mitre_attack"]["technique_id"] == "T1110.003"
    assert len(spray["evidence"]) == 5


def test_repeated_username_is_not_spraying():
    events = [auth_event(i) for i in range(5)]

    assert "possible_password_spraying" not in threat_types(events)


def test_success_after_failures():
    events = [auth_event(i) for i in range(5)]

    events.append(
        auth_event(5, event_type="login_success")
    )

    assert "success_after_failures" in threat_types(events)


def test_success_from_different_ip():
    events = [auth_event(i) for i in range(5)]

    events.append(
        auth_event(
            5,
            ip="192.0.2.20",
            event_type="login_success"
        )
    )

    assert "success_after_failures" not in threat_types(events)


def test_failures_outside_time_window():
    events = [
        auth_event(i * 6)
        for i in range(5)
    ]

    assert detect_threats(events) == []


def test_exact_five_minute_boundary():
    events = [
        auth_event(i)
        for i in [0, 1, 2, 3, 5]
    ]

    assert "possible_brute_force" in threat_types(events)


def test_beyond_five_minute_boundary():
    events = [
        auth_event(i)
        for i in [0, 1, 2, 3, 5.01]
    ]

    assert detect_threats(events) == []


def test_different_source_ips():
    events = [
        auth_event(i, ip=f"192.0.2.{i + 1}")
        for i in range(5)
    ]

    assert detect_threats(events) == []


def test_configurable_threshold():
    events = [auth_event(i) for i in range(3)]

    assert "possible_brute_force" in threat_types(
        events,
        brute_force_threshold=3
    )


def test_unsorted_events():
    events = [auth_event(i) for i in range(5)]
    events.reverse()

    assert "possible_brute_force" in threat_types(events)


def test_ordinary_login_activity():
    events = [
        auth_event(0),
        auth_event(1, event_type="login_success"),
        auth_event(2, event_type="login_success")
    ]

    assert detect_threats(events) == []


def test_success_outside_time_window():
    events = [auth_event(i) for i in range(5)]

    events.append(
        auth_event(10, event_type="login_success")
    )

    assert "success_after_failures" not in threat_types(events)


def test_no_repeated_brute_force_alert():
    events = [auth_event(0) for _ in range(10)]

    assert threat_types(events).count(
        "possible_brute_force"
    ) == 1



import json
from src.report_generator import generate_report


def test_empty_report():
    report = generate_report([], [], [])

    assert report["total_events"] == 0
    assert report["total_findings"] == 0
    assert report["findings"] == []

    assert report["severity_summary"] == {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0
    }


def test_report_event_count():
    events = [auth_event(i) for i in range(5)]
    findings = detect_threats(events)

    report = generate_report(events, findings, [])

    assert report["total_events"] == 5
    assert report["total_findings"] == 1


def test_report_severity_summary():
    events = [auth_event(i) for i in range(5)]
    findings = detect_threats(events)

    report = generate_report(events, findings, [])

    assert report["severity_summary"]["HIGH"] == 1
    assert report["severity_summary"]["LOW"] == 0


def test_report_evidence_and_mitre():
    events = [auth_event(i) for i in range(5)]
    findings = detect_threats(events)

    report = generate_report(events, findings, [])
    finding = report["findings"][0]

    assert len(finding["evidence"]) == 5
    assert finding["mitre_attack"]["technique_id"] == "T1110.001"
    assert len(finding["recommendations"]) > 0


def test_report_ai_analysis():
    events = [auth_event(i) for i in range(5)]
    findings = detect_threats(events)

    analysis = [{
        "event_id": findings[0]["event_id"],
        "threat_type": findings[0]["threat_type"],
        "summary": "Possible brute-force activity.",
        "explanation": "Repeated authentication failures.",
        "recommendation": "Review authentication settings.",
        "analysis_method": "ai_assisted_selection",
        "model": "qwen2.5:0.5b"
    }]

    report = generate_report(events, findings, analysis)
    finding = report["findings"][0]

    assert finding["ai_summary"] == analysis[0]["summary"]
    assert finding["ai_explanation"] == analysis[0]["explanation"]
    assert finding["analysis_method"] == "ai_assisted_selection"
    assert finding["ai_model"] == "qwen2.5:0.5b"

    assert analysis[0]["recommendation"] in finding["recommendations"]


def test_report_without_ai():
    events = [auth_event(i) for i in range(5)]
    findings = detect_threats(events)

    report = generate_report(events, findings, [])

    finding = report["findings"][0]

    assert finding["analysis_method"] == "not_available"
    assert finding["ai_explanation"] is None
    assert len(finding["recommendations"]) > 0


def test_report_json_serialization():
    events = [auth_event(i) for i in range(5)]
    findings = detect_threats(events)

    report = generate_report(events, findings, [])

    serialized = json.dumps(report)
    restored = json.loads(serialized)

    assert restored == report


def test_report_multiple_findings():
    events = [
        auth_event(i, username=f"user{i}")
        for i in range(5)
    ]

    findings = detect_threats(events)
    report = generate_report(events, findings, [])

    assert report["total_findings"] == 2
    assert report["severity_summary"]["HIGH"] == 2
    assert report["threat_summary"]["possible_brute_force"] == 1
    assert report["threat_summary"]["possible_password_spraying"] == 1


def test_report_ai_matching_same_event():
    events = [
        auth_event(i, username=f"user{i}")
        for i in range(5)
    ]

    findings = detect_threats(events)

    analysis = [
        {
            "event_id": finding["event_id"],
            "threat_type": finding["threat_type"],
            "summary": finding["threat_type"]
        }
        for finding in findings
    ]

    report = generate_report(events, findings, analysis)

    for finding in report["findings"]:
        assert finding["ai_summary"] == finding["threat_type"]
