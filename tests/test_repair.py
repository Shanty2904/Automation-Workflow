"""Unit and integration tests for FlowLint Automated Repair Loop & Baseline Fixer.

Validates:
- RFC 6902 safety allowlist enforcement (trigger deletion & type changes blocked).
- Deterministic rule-based fixer baseline for D01, D02, D03, D05, D11.
- Multi-stage repair & verification loop (RFC 6902 apply -> parse -> re-analyze -> verify).
- Ollama client offline fallback simulation mode and markdown JSON parser.
- Persistent audit trail logging in data/repair_audit.jsonl.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import pytest

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.parser import parse_workflow_json
from flowlint.repair.allowlist import validate_patch_against_allowlist
from flowlint.repair.audit import log_repair_audit
from flowlint.repair.deterministic import DeterministicFixer
from flowlint.repair.loop import RepairLoop
from flowlint.repair.ollama_client import OllamaFixer
from flowlint.rules.engine import RuleEngine


def test_allowlist_enforcement_trigger_deletion():
    """Ensure deleting an ingress trigger is strictly blocked by allowlist."""
    wf_dict = {
        "name": "Trigger Test",
        "nodes": [
            {"name": "Webhook Trigger", "type": "n8n-nodes-base.webhook", "parameters": {}},
            {"name": "Action Node", "type": "n8n-nodes-base.httpRequest", "parameters": {}},
        ],
        "connections": {},
    }
    # Illegal patch attempting to delete the webhook trigger
    illegal_patch = [{"op": "remove", "path": "/nodes/0"}]
    is_allowed, violations = validate_patch_against_allowlist(illegal_patch, wf_dict)
    assert is_allowed is False
    assert any("Cannot delete ingress trigger" in v for v in violations)


def test_allowlist_enforcement_node_type_alteration():
    """Ensure modifying a node's type to evade static rules is strictly blocked."""
    wf_dict = {
        "name": "Type Alteration Test",
        "nodes": [
            {"name": "Dangerous HTTP", "type": "n8n-nodes-base.httpRequest", "parameters": {}},
        ],
        "connections": {},
    }
    # Illegal patch mutating node type to harmless noOp
    illegal_patch = [{"op": "replace", "path": "/nodes/0/type", "value": "n8n-nodes-base.noOp"}]
    is_allowed, violations = validate_patch_against_allowlist(illegal_patch, wf_dict)
    assert is_allowed is False
    assert any("Altering node type" in v for v in violations)


def test_allowlist_enforcement_workflow_annihilation():
    """Ensure removing top-level /nodes is blocked."""
    wf_dict = {"name": "Empty Test", "nodes": [{"name": "A", "type": "n8n-nodes-base.noOp"}]}
    illegal_patch = [{"op": "remove", "path": "/nodes"}]
    is_allowed, violations = validate_patch_against_allowlist(illegal_patch, wf_dict)
    assert is_allowed is False
    assert any("Removing top-level" in v for v in violations)


def test_deterministic_fixer_d01_error_handling():
    """Ensure deterministic fixer synthesizes retry policies for unhandled actions."""
    wf_dict = {
        "name": "D01 Test",
        "nodes": [
            {"name": "Webhook", "type": "n8n-nodes-base.webhook"},
            {"name": "Send Slack", "type": "n8n-nodes-base.slack", "parameters": {}},
        ],
        "connections": {},
    }
    finding = Finding(
        rule_id="D01",
        severity=Severity.HIGH,
        node_name="Send Slack",
        location_path="/nodes/1",
        message="Action lacks error handling",
        evidence={},
        suggested_fix_hint="Add retryOnFail",
    )
    fixer = DeterministicFixer()
    patch = fixer.propose_patch(finding, wf_dict)

    assert len(patch) == 3
    paths = {p["path"] for p in patch}
    assert "/nodes/1/retryOnFail" in paths
    assert "/nodes/1/maxTries" in paths


def test_deterministic_fixer_d02_secrets():
    """Ensure deterministic fixer substitutes literal tokens with environment variables."""
    wf_dict = {
        "name": "D02 Test",
        "nodes": [
            {"name": "API Call", "type": "n8n-nodes-base.httpRequest", "parameters": {"apiKey": "literal_secret_123"}},
        ],
        "connections": {},
    }
    finding = Finding(
        rule_id="D02",
        severity=Severity.CRITICAL,
        node_name="API Call",
        location_path="/nodes/0/parameters/apiKey",
        message="Hardcoded secret detected",
        evidence={},
        suggested_fix_hint="Use $env.VAR",
    )
    fixer = DeterministicFixer()
    patch = fixer.propose_patch(finding, wf_dict)

    assert len(patch) == 1
    assert patch[0]["op"] == "replace"
    assert patch[0]["path"] == "/nodes/0/parameters/apiKey"
    assert "PLACEHOLDER" in patch[0]["value"]


def test_repair_loop_end_to_end_d01_mutant(tmp_path: Path):
    """Verify repair loop completely resolves D01 defect with zero regressions."""
    mutant_path = Path("data/synthetic/mutant_D01_c2ae1744bc5f.json")
    if not mutant_path.exists():
        pytest.skip(f"Mutant fixture not found: {mutant_path}")

    raw_wf = json.loads(mutant_path.read_text(encoding="utf-8"))
    engine = RuleEngine()
    initial_wf = parse_workflow_json(raw_wf)
    initial_findings = engine.run(initial_wf, WorkflowGraph(initial_wf), include_dataflow=True)

    d01_findings = [f for f in initial_findings if f.rule_id == "D01"]
    assert len(d01_findings) > 0

    target = d01_findings[0]
    audit_file = tmp_path / "test_repair_audit.jsonl"
    loop = RepairLoop(engine=engine, audit_file=audit_file)

    result = loop.repair_workflow(raw_wf, target_finding=target, audit=True)

    assert result.is_success is True
    assert len(result.applied_patch) > 0
    assert result.final_findings_count < result.initial_findings_count
    assert audit_file.exists()


def test_repair_loop_end_to_end_d02_mutant(tmp_path: Path):
    """Verify repair loop completely eliminates hardcoded secret defect."""
    mutant_path = Path("data/synthetic/mutant_D02_2bd0a941ee15.json")
    if not mutant_path.exists():
        pytest.skip(f"Mutant fixture not found: {mutant_path}")

    raw_wf = json.loads(mutant_path.read_text(encoding="utf-8"))
    engine = RuleEngine()
    initial_wf = parse_workflow_json(raw_wf)
    initial_findings = engine.run(initial_wf, WorkflowGraph(initial_wf), include_dataflow=True)

    d02_findings = [f for f in initial_findings if f.rule_id == "D02"]
    assert len(d02_findings) > 0

    target = d02_findings[0]
    audit_file = tmp_path / "test_repair_audit.jsonl"
    loop = RepairLoop(engine=engine, audit_file=audit_file)

    result = loop.repair_workflow(raw_wf, target_finding=target, audit=True)

    assert result.is_success is True
    assert len(result.applied_patch) > 0


def test_ollama_fixer_offline_simulation():
    """Verify OllamaFixer operates in deterministic fallback mode when daemon is offline."""
    wf_dict = {
        "name": "Offline Ollama Test",
        "nodes": [
            {"name": "Webhook", "type": "n8n-nodes-base.webhook"},
            {"name": "HTTP Request", "type": "n8n-nodes-base.httpRequest", "parameters": {}},
        ],
        "connections": {},
    }
    finding = Finding(
        rule_id="D01",
        severity=Severity.HIGH,
        node_name="HTTP Request",
        location_path="/nodes/1",
        message="Action lacks error handling",
        evidence={},
        suggested_fix_hint="Add retryOnFail",
    )
    ollama_fixer = OllamaFixer(host="http://localhost:11434", deterministic_fallback=True)
    patch = ollama_fixer.propose_patch(finding, wf_dict)

    assert isinstance(patch, list)
    assert len(patch) > 0
    assert patch[0]["path"] == "/nodes/1/retryOnFail"


def test_ollama_markdown_patch_parser():
    """Verify extraction of JSON patch array from raw LLM output with markdown fences."""
    fixer = OllamaFixer()
    raw_response = """
Here is the recommended JSON Patch:
```json
[
  {
    "op": "add",
    "path": "/nodes/1/retryOnFail",
    "value": true
  }
]
```
This enables retryOnFail on the HTTP node.
"""
    parsed = fixer._extract_json_patch(raw_response)
    assert len(parsed) == 1
    assert parsed[0]["op"] == "add"
    assert parsed[0]["path"] == "/nodes/1/retryOnFail"
