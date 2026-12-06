from src.parser import parse_logs
from src.detection_engine import detect_threats


def test_five_failures_from_same_ip_detect_brute_force():
    events = parse_logs("data/ssh_bruteforce.jsonl")

    findings = detect_threats(events)

    brute_force_findings = [
        finding for finding in findings
        if finding["threat_type"] == "possible_brute_force"
    ]

    assert len(brute_force_findings) >= 1

    finding = brute_force_findings[0]

    assert finding["severity"] == "HIGH"
    assert finding["source_ip"] == "127.0.0.1"
    assert finding["username"] == "sshtest"
    assert finding["mitre_attack"]["technique_id"] == "T1110.001"
    assert finding["mitre_attack"]["technique_name"] == "Password Guessing"
    assert len(finding["evidence"]) == 5
