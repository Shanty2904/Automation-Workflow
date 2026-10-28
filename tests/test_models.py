"""Unit tests for FlowLint Finding models and SARIF v2.1.0 serialization."""

import pytest
from flowlint.models import Finding, Severity, findings_to_sarif


def test_finding_instantiation_and_normalization():
    f = Finding(
        rule_id="D01",
        severity=Severity.HIGH,
        node_name="HTTP Request",
        node_id="test-uuid-1",
        message="Mutating HTTP request lacks error handling.",
        evidence={"method": "POST", "url": "https://api.example.com"},
        location_path="nodes/0/parameters/url",  # Missing leading slash
        suggested_fix_hint="Configure onError or retryOnFail.",
    )
    # Check that validator prepends slash to JSON pointer
    assert f.location_path == "/nodes/0/parameters/url"
    assert f.severity == Severity.HIGH
    assert f.severity.to_sarif_level() == "error"

    data = f.to_dict()
    assert data["rule_id"] == "D01"
    assert data["severity"] == "HIGH"
    assert data["node_name"] == "HTTP Request"


def test_sarif_export_structure():
    f1 = Finding(
        rule_id="D01",
        severity=Severity.HIGH,
        node_name="Node A",
        message="Missing error handling",
        location_path="/nodes/0",
        suggested_fix_hint="Add retry",
    )
    f2 = Finding(
        rule_id="D02",
        severity=Severity.MEDIUM,
        node_name="Node B",
        message="Hardcoded secret detected",
        location_path="/nodes/1/parameters/key",
        suggested_fix_hint="Use credentials",
    )

    sarif = findings_to_sarif([f1, f2], workflow_path="workflows/sample.json")

    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "FlowLint"
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 2
    assert {r["id"] for r in rules} == {"D01", "D02"}

    results = run["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "D01"
    assert results[0]["level"] == "error"
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "workflows/sample.json"
    assert results[1]["ruleId"] == "D02"
    assert results[1]["level"] == "warning"
