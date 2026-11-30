# Security Log Data Format

## 1. Overview

The project uses JSON Lines (JSONL) format for security log input. Each line contains one JSON object representing a security event.

## 2. Required Fields

Every log event must contain these six fields:

| Field | Data Type | Description |
|---|---|---|
| timestamp | String | Event time in ISO 8601 UTC format |
| source_ip | String | IP address associated with the event |
| username | String | User account involved |
| event_type | String | Type of security event |
| severity | String | LOW, MEDIUM, HIGH, or CRITICAL |
| message | String | Description of the event |

## 3. Supported Event Types

- login_success
- login_failure
- suspicious_login
- privilege_escalation
- suspicious_process_execution

## 4. Example Log Entry

{"timestamp":"2026-11-30T09:00:00Z","source_ip":"203.0.113.50","username":"admin","event_type":"login_failure","severity":"MEDIUM","message":"Failed login attempt"}

## 5. Detection Rules

- Five or more failed login attempts from the same source IP within five minutes indicate a possible brute-force attack.
- suspicious_login events should generate MEDIUM severity findings.
- privilege_escalation events should generate HIGH severity findings.
- suspicious_process_execution events should generate HIGH severity findings.
- Normal login_success events should not generate threat findings by themselves.

## 6. Validation Rules

- All six required fields must be present.
- Timestamps must use ISO 8601 UTC format.
- Severity must be one of the four supported values.
- Invalid JSON records or missing fields must produce clear errors.
- The parser must not silently ignore malformed records.

## 7. Output Format

Detection findings should include:

- event_id
- event_type
- source_ip
- username
- threat_detected
- threat_type
- severity
- confidence
- description

Confidence must be represented as a value between 0 and 1. It is a prototype score, not a statistically calibrated probability.

