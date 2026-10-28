"""Unit and integration tests for FlowLint Data-Flow & Taint Analysis Engine.

Validates source/sink/sanitizer detection, graph/expression propagation,
sanitizer suppression, and thesis audit traceability.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from flowlint.dataflow.engine import DataFlowEngine
from flowlint.dataflow.models import (
    SanitizerType,
    SinkType,
    TaintChain,
    TaintType,
)
from flowlint.dataflow.sanitizers import inspect_node_sanitizer
from flowlint.dataflow.sinks import find_taint_sinks
from flowlint.dataflow.sources import find_taint_sources
from flowlint.models import findings_to_sarif
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.parser.parser import parse_workflow_json


def make_workflow(nodes: list, connections: dict) -> tuple[Workflow, WorkflowGraph]:
    """Helper to instantiate Workflow and WorkflowGraph from minimal specs."""
    data = {
        "name": "Test Dataflow Workflow",
        "nodes": nodes,
        "connections": connections,
    }
    wf = parse_workflow_json(data)
    graph = WorkflowGraph(wf)
    return wf, graph


def test_taint_source_detection_triggers():
    """Ensure ingress webhook, form, and chat triggers are classified as untrusted inputs."""
    nodes = [
        {"name": "Webhook Ingress", "type": "n8n-nodes-base.webhook", "parameters": {}},
        {"name": "Chat Ingress", "type": "@n8n/n8n-nodes-langchain.chatTrigger", "parameters": {}},
    ]
    wf, graph = make_workflow(nodes, {})
    sources = find_taint_sources(wf, graph)

    untrusted = [s for s in sources if s.taint_type == TaintType.UNTRUSTED_INPUT]
    assert len(untrusted) == 2
    names = {s.node_name for s in untrusted}
    assert "Webhook Ingress" in names
    assert "Chat Ingress" in names


def test_taint_source_detection_ai():
    """Ensure LangChain agents and chains are identified as AI-generated sources."""
    nodes = [
        {"name": "AI Agent", "type": "@n8n/n8n-nodes-langchain.agent", "parameters": {}},
        {"name": "OpenAI Model", "type": "@n8n/n8n-nodes-langchain.openAi", "parameters": {}},
    ]
    wf, graph = make_workflow(nodes, {})
    sources = find_taint_sources(wf, graph)

    ai_sources = [s for s in sources if s.taint_type == TaintType.AI_GENERATED]
    assert len(ai_sources) >= 1
    assert any(s.node_name == "AI Agent" for s in ai_sources)


def test_taint_source_detection_credentials_and_pii():
    """Ensure $env secrets and PII field expressions are flagged as sources."""
    nodes = [
        {
            "name": "Config Node",
            "type": "n8n-nodes-base.set",
            "parameters": {
                "values": {
                    "string": [
                        {"name": "user_password", "value": "super_secret"},
                        {"name": "apiKey", "value": "={{ $env.STRIPE_SECRET_KEY }}"},
                    ]
                }
            },
        }
    ]
    wf, graph = make_workflow(nodes, {})
    sources = find_taint_sources(wf, graph)

    source_types = {s.taint_type for s in sources}
    assert TaintType.CREDENTIAL in source_types
    assert TaintType.PII in source_types


def test_taint_sink_detection():
    """Ensure HTTP, Messaging, DB mutations, and ExecCommand are classified accurately."""
    nodes = [
        {"name": "Call API", "type": "n8n-nodes-base.httpRequest", "parameters": {}},
        {"name": "Alert Team", "type": "n8n-nodes-base.slack", "parameters": {}},
        {"name": "Run Bash", "type": "n8n-nodes-base.executeCommand", "parameters": {}},
        {"name": "Insert DB", "type": "n8n-nodes-base.postgres", "parameters": {"operation": "insert"}},
    ]
    wf, graph = make_workflow(nodes, {})
    sinks = find_taint_sinks(wf, graph)

    sink_types = {s.node_name: s.sink_type for s in sinks}
    assert sink_types["Call API"] == SinkType.EXTERNAL_NETWORK
    assert sink_types["Alert Team"] == SinkType.MESSAGING
    assert sink_types["Run Bash"] == SinkType.PRIVILEGED_EXECUTION
    assert sink_types["Insert DB"] == SinkType.DATABASE_MUTATION


def test_sanitizer_crypto():
    """Ensure crypto node acts as a sanitizer for PII and Credential taint."""
    crypto_node_data = {
        "name": "Hash Password",
        "type": "n8n-nodes-base.crypto",
        "parameters": {"action": "hash", "type": "sha256"},
    }
    wf, _ = make_workflow([crypto_node_data], {})
    node = wf.nodes[0]

    san_pii = inspect_node_sanitizer(node, TaintType.PII)
    assert san_pii is not None
    assert san_pii.sanitizer_type == SanitizerType.CRYPTO_HASH

    san_untrusted = inspect_node_sanitizer(node, TaintType.UNTRUSTED_INPUT)
    # Crypto does NOT sanitize arbitrary untrusted command injection payloads
    assert san_untrusted is None


def test_sanitizer_conditional_guard():
    """Ensure IF node acts as a sanitizer for untrusted inputs and AI outputs."""
    if_node_data = {
        "name": "Verify Approval",
        "type": "n8n-nodes-base.if",
        "parameters": {},
    }
    wf, _ = make_workflow([if_node_data], {})
    node = wf.nodes[0]

    san_ai = inspect_node_sanitizer(node, TaintType.AI_GENERATED)
    assert san_ai is not None
    assert san_ai.sanitizer_type == SanitizerType.CONDITIONAL_GUARD

    san_untrusted = inspect_node_sanitizer(node, TaintType.UNTRUSTED_INPUT)
    assert san_untrusted is not None
    assert san_untrusted.sanitizer_type == SanitizerType.CONDITIONAL_GUARD


def test_sanitizer_set_projection():
    """Ensure Set node with keepOnlySet sanitizes PII by stripping undeclared properties."""
    set_node_data = {
        "name": "Strip Sensitive Fields",
        "type": "n8n-nodes-base.set",
        "parameters": {"keepOnlySet": True, "values": {"string": [{"name": "safe_field", "value": "ok"}]}},
    }
    wf, _ = make_workflow([set_node_data], {})
    node = wf.nodes[0]

    san_pii = inspect_node_sanitizer(node, TaintType.PII)
    assert san_pii is not None
    assert san_pii.sanitizer_type == SanitizerType.EXPLICIT_PROJECTION


def test_unsanitized_taint_propagation():
    """Detect unsanitized flow from Webhook to ExecuteCommand (Command Injection)."""
    nodes = [
        {"name": "Webhook Trigger", "type": "n8n-nodes-base.webhook", "parameters": {}},
        {"name": "Execute Script", "type": "n8n-nodes-base.executeCommand", "parameters": {}},
    ]
    conns = {
        "Webhook Trigger": {
            "main": [[{"node": "Execute Script", "type": "main", "index": 0}]]
        }
    }
    wf, graph = make_workflow(nodes, conns)
    engine = DataFlowEngine()
    chains = engine.analyze(wf, graph)

    assert len(chains) == 1
    chain = chains[0]
    assert chain.source.node_name == "Webhook Trigger"
    assert chain.sink.node_name == "Execute Script"
    assert chain.is_sanitized is False
    assert chain.taint_type == TaintType.UNTRUSTED_INPUT

    # Test conversion to Finding
    findings = engine.generate_findings(wf, graph)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "D09"
    assert "Webhook Trigger" in f.message
    assert "Execute Script" in f.message
    assert f.evidence["is_sanitized"] is False


def test_sanitized_taint_propagation_suppresses_finding():
    """Ensure an intervening IF validation guard neutralizes untrusted flow to ExecuteCommand."""
    nodes = [
        {"name": "Webhook Trigger", "type": "n8n-nodes-base.webhook", "parameters": {}},
        {"name": "Validate Auth", "type": "n8n-nodes-base.if", "parameters": {}},
        {"name": "Execute Script", "type": "n8n-nodes-base.executeCommand", "parameters": {}},
    ]
    conns = {
        "Webhook Trigger": {
            "main": [[{"node": "Validate Auth", "type": "main", "index": 0}]]
        },
        "Validate Auth": {
            "main": [[{"node": "Execute Script", "type": "main", "index": 0}]]
        },
    }
    wf, graph = make_workflow(nodes, conns)
    engine = DataFlowEngine()
    chains = engine.analyze(wf, graph)

    assert len(chains) == 1
    assert chains[0].is_sanitized is True
    assert len(chains[0].sanitizers) == 1
    assert chains[0].sanitizers[0].node_name == "Validate Auth"

    # Because it is sanitized, generate_findings() must NOT produce an alert
    findings = engine.generate_findings(wf, graph)
    assert len(findings) == 0


def test_expression_dereference_taint():
    """Ensure cross-node taint is tracked when a sink directly dereferences a source via $node."""
    nodes = [
        {"name": "Webhook Input", "type": "n8n-nodes-base.webhook", "parameters": {}},
        {"name": "Unrelated Node", "type": "n8n-nodes-base.noOp", "parameters": {}},
        {
            "name": "Send Slack",
            "type": "n8n-nodes-base.slack",
            "parameters": {
                "text": "={{ $('Webhook Input').item.json.password }}",
            },
        },
    ]
    # No direct control-flow connection between Webhook Input and Send Slack
    conns = {
        "Webhook Input": {
            "main": [[{"node": "Unrelated Node", "type": "main", "index": 0}]]
        }
    }
    wf, graph = make_workflow(nodes, conns)
    engine = DataFlowEngine()
    chains = engine.analyze(wf, graph)

    # Send Slack explicitly pulls password from Webhook Input
    slack_chains = [c for c in chains if c.sink.node_name == "Send Slack"]
    assert len(slack_chains) >= 1
    assert any(c.is_sanitized is False for c in slack_chains)

    findings = engine.generate_findings(wf, graph)
    assert any("Send Slack" in f.node_name for f in findings)


def test_ai_agent_to_database_mutation():
    """Ensure LLM generation directly updating database is flagged."""
    nodes = [
        {"name": "Support Agent", "type": "@n8n/n8n-nodes-langchain.agent", "parameters": {}},
        {"name": "Update Customer DB", "type": "n8n-nodes-base.postgres", "parameters": {"operation": "update"}},
    ]
    conns = {
        "Support Agent": {
            "main": [[{"node": "Update Customer DB", "type": "main", "index": 0}]]
        }
    }
    wf, graph = make_workflow(nodes, conns)
    engine = DataFlowEngine()
    findings = engine.generate_findings(wf, graph)

    assert len(findings) == 1
    assert findings[0].rule_id == "D07"
    assert "Support Agent" in findings[0].message
    assert "Update Customer DB" in findings[0].message


def test_dataflow_sarif_export():
    """Ensure findings generated by DataFlowEngine serialize cleanly to valid SARIF v2.1.0."""
    nodes = [
        {"name": "Webhook", "type": "n8n-nodes-base.webhook", "parameters": {}},
        {"name": "Run Cmd", "type": "n8n-nodes-base.executeCommand", "parameters": {}},
    ]
    conns = {
        "Webhook": {
            "main": [[{"node": "Run Cmd", "type": "main", "index": 0}]]
        }
    }
    wf, graph = make_workflow(nodes, conns)
    findings = DataFlowEngine().generate_findings(wf, graph)
    assert len(findings) > 0

    sarif = findings_to_sarif(findings, workflow_path="test_wf.json")
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == len(findings)
    assert results[0]["ruleId"] == findings[0].rule_id
