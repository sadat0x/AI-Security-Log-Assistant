from copy import deepcopy
from unittest.mock import patch
from urllib.error import URLError
from io import BytesIO
import json

import pytest

from src.ai_analyzer import analyze_events


@pytest.fixture
def findings():
    return [{
        "event_id": "EVT-001",
        "event_type": "suspicious_login",
        "source_ip": "192.0.2.10",
        "username": "testuser",
        "threat_detected": True,
        "threat_type": "suspicious_login",
        "severity": "MEDIUM",
        "confidence": 1.0,
        "description": "Login from unusual location."
    }]


@pytest.mark.parametrize("choice", [0, 1])
def test_valid_ai_selection(findings, choice):
    with patch(
        "src.ai_analyzer.request_ai",
        return_value={"choice": choice}
    ):
        result = analyze_events(findings)[0]

    assert result["analysis_method"] == "ai_assisted_selection"
    assert result["recommendation"]
    assert result["explanation"]


def test_original_findings_unchanged(findings):
    original = deepcopy(findings)

    with patch(
        "src.ai_analyzer.request_ai",
        return_value={"choice": 0}
    ):
        analyze_events(findings)

    assert findings == original


def test_empty_findings():
    assert analyze_events([]) == []


def test_evidence_preserved(findings):
    with patch(
        "src.ai_analyzer.request_ai",
        return_value={"choice": 0}
    ):
        result = analyze_events(findings)[0]

    assert result["event_id"] == findings[0]["event_id"]
    assert result["threat_type"] == findings[0]["threat_type"]
    assert result["severity"] == findings[0]["severity"]
    assert result["evidence"] == findings[0]["description"]


def test_ollama_unavailable(findings):
    with patch(
        "src.ai_analyzer.request_ai",
        side_effect=URLError("Service unavailable")
    ):
        result = analyze_events(findings)[0]

    assert result["analysis_method"] == "rule_based_fallback"
    assert result["fallback_reason"] == "URLError"


@pytest.mark.parametrize("response", [
    {"choice": 2},
    {"choice": -1},
    {"choice": "0"},
    {"choice": True},
    {},
    None,
    []
])
def test_invalid_ai_response(findings, response):
    original = deepcopy(findings)

    with patch(
        "src.ai_analyzer.request_ai",
        return_value=response
    ):
        result = analyze_events(findings)[0]

    assert result["analysis_method"] == "rule_based_fallback"
    assert result["severity"] == "MEDIUM"
    assert result["evidence"] == original[0]["description"]
    assert findings == original


@pytest.mark.parametrize("raw_response", [
    b"invalid json",
    json.dumps({
        "response": "invalid json",
        "done_reason": "stop"
    }).encode(),
    json.dumps({
        "response": '{"choice":',
        "done_reason": "length"
    }).encode(),
    json.dumps({
        "done_reason": "stop"
    }).encode(),
    json.dumps({
        "response": None,
        "done_reason": "stop"
    }).encode()
])
def test_malformed_api_response(findings, raw_response):
    original = deepcopy(findings)

    with patch(
        "src.ai_analyzer.urlopen",
        return_value=BytesIO(raw_response)
    ):
        result = analyze_events(findings)[0]

    assert result["analysis_method"] == "rule_based_fallback"
    assert result["severity"] == "MEDIUM"
    assert result["evidence"] == original[0]["description"]
    assert findings == original
