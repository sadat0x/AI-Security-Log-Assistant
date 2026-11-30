# Day 1 Research – AI-Powered Security Log Analysis Assistant

## 1. Research Overview

The purpose of this research is to understand how security log analysis can help identify suspicious activities and potential cyber threats.

## 2. Security Log Analysis

Security logs record activities occurring on computer systems and networks. They can contain information about user authentication, system events, and potentially suspicious behavior.

Analyzing these records helps security teams investigate incidents and identify unusual activity.

## 3. Common Security Threats

The prototype will focus on the following threat categories:

- Brute-force login attempts
- Suspicious login activity
- Privilege escalation
- Suspicious process execution

## 4. Proposed Detection Methods

### Brute-Force Detection

Identify repeated failed login attempts from the same source IP address within a five-minute window.

### Suspicious Login Detection

Identify log records explicitly marked as suspicious login activity.

### Privilege Escalation Detection

Identify events indicating possible unauthorized privilege changes.

### Suspicious Process Detection

Identify events indicating potentially suspicious process execution.

## 5. Role of AI-Assisted Analysis

The proposed AI analysis component will explain detected findings in understandable language and provide recommendations.

The initial prototype may use rule-based analysis. A real AI model integration will be considered separately and will not be claimed unless implemented and tested.

## 6. Proposed Technology

- Python for application development
- JSON and JSONL for structured log data
- Git and GitHub for collaboration and version control
- Pytest for testing
- Rule-based detection for the initial prototype

## 7. Research References

- NIST Special Publication 800-92: Guide to Computer Security Log Management.
- MITRE ATT&CK: Brute Force (T1110).
- NIST AI Risk Management Framework (AI RMF 1.0).

## 8. Day 1 Conclusion

The research establishes the initial scope, threat categories, detection approach, and technology choices for the proposed security log analysis assistant. These findings will guide implementation and testing.
