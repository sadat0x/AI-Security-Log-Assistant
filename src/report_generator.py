
from collections import Counter
from datetime import datetime, timezone


RECOMMENDATIONS = {
    "possible_brute_force": [
        "Review failed authentication records.",
        "Consider authentication rate limiting.",
        "Enable multi-factor authentication where supported."
    ],
    "possible_password_spraying": [
        "Review authentication attempts across affected accounts.",
        "Monitor repeated failures from the same source IP.",
        "Review password policies and MFA coverage."
    ],
    "success_after_failures": [
        "Verify the successful login with the account owner.",
        "Review subsequent account activity.",
        "Investigate possible unauthorized access."
    ],
    "suspicious_login": [
        "Verify the login with the account owner."
    ],
    "privilege_escalation": [
        "Review permission changes and confirm authorization."
    ],
    "suspicious_process_execution": [
        "Investigate the suspicious process and audit records."
    ]
}


def generate_report(
    events: list[dict],
    findings: list[dict],
    ai_analysis: list[dict]
) -> dict:

    severity_counts = Counter(
        finding["severity"] for finding in findings
    )

    threat_counts = Counter(
        finding["threat_type"] for finding in findings
    )

    ai_lookup = {
        (item["event_id"], item["threat_type"]): item
        for item in ai_analysis
    }

    detailed_findings = []

    for finding in findings:
        threat_type = finding["threat_type"]

        analysis = ai_lookup.get(
            (finding["event_id"], threat_type),
            {}
        )

        recommendations = list(
            RECOMMENDATIONS.get(
                threat_type,
                ["Review the supplied security evidence."]
            )
        )

        ai_recommendation = analysis.get("recommendation")

        if (
            ai_recommendation
            and ai_recommendation not in recommendations
        ):
            recommendations.append(ai_recommendation)

        detailed_findings.append({
            "event_id": finding["event_id"],
            "timestamp": finding.get("timestamp"),
            "event_type": finding["event_type"],
            "source_ip": finding["source_ip"],
            "username": finding["username"],
            "threat_detected": finding["threat_detected"],
            "threat_type": threat_type,
            "severity": finding["severity"],
            "confidence": finding["confidence"],
            "description": finding["description"],
            "evidence": finding.get("evidence", []),
            "mitre_attack": finding.get("mitre_attack"),
            "ai_summary": analysis.get("summary"),
            "ai_explanation": analysis.get("explanation"),
            "analysis_method": analysis.get(
                "analysis_method",
                "not_available"
            ),
            "ai_model": analysis.get("model"),
            "fallback_reason": analysis.get("fallback_reason"),
            "recommendations": recommendations
        })

    return {
        "report_title": "Security Log Analysis Report",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_events": len(events),
        "total_findings": len(findings),
        "severity_summary": {
            level: severity_counts.get(level, 0)
            for level in [
                "LOW", "MEDIUM", "HIGH", "CRITICAL"
            ]
        },
        "threat_summary": dict(threat_counts),
        "findings": detailed_findings,
        "limitations": [
            "Findings indicate possible threats, not confirmed attacks.",
            "Confidence scores are not calibrated probabilities.",
            "Multiple findings may relate to the same event.",
            "AI-assisted recommendations require human review."
        ]
    }
