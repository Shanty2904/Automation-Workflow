"""Comprehensive positive and negative unit tests for static rules D01 through D12."""

import pytest
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.parser import parse_workflow_json
from flowlint.rules.d01_no_error_handling import D01NoErrorHandling
from flowlint.rules.d02_hardcoded_secrets import D02HardcodedSecrets
from flowlint.rules.d03_mutating_http import D03MutatingHttp
from flowlint.rules.d04_unguarded_webhook import D04UnguardedWebhook
from flowlint.rules.d05_orphan_nodes import D05OrphanNodes
from flowlint.rules.d06_uncontrolled_cycles import D06UncontrolledCycles
from flowlint.rules.d07_unguarded_llm_action import D07UnguardedLlmAction
from flowlint.rules.d08_sensitive_data_flow import D08SensitiveDataFlow
from flowlint.rules.d09_risky_code import D09RiskyCode
from flowlint.rules.d10_unknown_node_types import D10UnknownNodeTypes
from flowlint.rules.d11_disabled_nodes_on_path import D11DisabledNodesOnPath
from flowlint.rules.d12_broken_expression_references import D12BrokenExpressionReferences
from flowlint.rules.engine import RuleEngine


# ==========================================
# Rule D01: No Error Handling
# ==========================================
def test_d01_positive_no_error_handling():
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "HTTP Call", "type": "n8n-nodes-base.httpRequest"},
        ],
        "connections": {"Trigger": {"main": [[{"node": "HTTP Call", "type": "main", "index": 0}]]}},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D01NoErrorHandling().check(wf, WorkflowGraph(wf))
    assert len(findings) == 1
    assert findings[0].rule_id == "D01"


def test_d01_negative_global_error_workflow_present():
    raw_wf = {
        "settings": {"errorWorkflow": "error_handler_subflow"},
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "HTTP Call", "type": "n8n-nodes-base.httpRequest"},
        ],
        "connections": {"Trigger": {"main": [[{"node": "HTTP Call", "type": "main", "index": 0}]]}},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D01NoErrorHandling().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


def test_d01_negative_node_level_retry_configured():
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "HTTP Call", "type": "n8n-nodes-base.httpRequest", "retryOnFail": True, "maxTries": 3},
        ],
        "connections": {"Trigger": {"main": [[{"node": "HTTP Call", "type": "main", "index": 0}]]}},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D01NoErrorHandling().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D02: Hardcoded Secrets
# ==========================================
def test_d02_positive_hardcoded_token():
    raw_wf = {
        "nodes": [
            {
                "name": "HTTP Call",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "headerAuth": "Bearer sk_live_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
                },
            }
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D02HardcodedSecrets().check(wf, WorkflowGraph(wf))
    assert len(findings) >= 1
    assert findings[0].rule_id == "D02"


def test_d02_negative_expression_and_placeholders():
    raw_wf = {
        "nodes": [
            {
                "name": "HTTP Call",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "headerAuth": "={{ $env.SECRET_TOKEN }}",
                    "placeholder": "YOUR_API_KEY_HERE",
                },
            }
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D02HardcodedSecrets().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D03: Mutating HTTP Without Retry
# ==========================================
def test_d03_positive_mutating_http_without_retry():
    raw_wf = {
        "nodes": [
            {
                "name": "Create User",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {"method": "POST", "url": "https://api.example.com/users"},
            }
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D03MutatingHttp().check(wf, WorkflowGraph(wf))
    assert len(findings) == 1
    assert findings[0].rule_id == "D03"


def test_d03_negative_with_retry_or_get_method():
    raw_wf = {
        "nodes": [
            {
                "name": "Get User",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {"method": "GET", "url": "https://api.example.com/users"},
            },
            {
                "name": "Create User With Retry",
                "type": "n8n-nodes-base.httpRequest",
                "retryOnFail": True,
                "maxTries": 3,
                "parameters": {"method": "POST", "url": "https://api.example.com/users"},
            },
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D03MutatingHttp().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D04: Unguarded Webhook Trigger
# ==========================================
def test_d04_positive_unguarded_webhook():
    raw_wf = {
        "nodes": [
            {
                "name": "Webhook Inbound",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"authentication": "none", "path": "inbound"},
            },
            {"name": "Slack Alert", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {"Webhook Inbound": {"main": [[{"node": "Slack Alert", "type": "main", "index": 0}]]}},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D04UnguardedWebhook().check(wf, WorkflowGraph(wf))
    assert len(findings) == 1
    assert findings[0].rule_id == "D04"


def test_d04_negative_authenticated_or_deduplicated():
    raw_wf = {
        "nodes": [
            {
                "name": "Webhook Auth",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"authentication": "headerAuth", "path": "auth-inbound"},
            },
            {
                "name": "Webhook Dedup",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"authentication": "none", "path": "dedup-inbound"},
            },
            {
                "name": "Check Redis Deduplication",
                "type": "n8n-nodes-base.if",
            },
        ],
        "connections": {
            "Webhook Dedup": {"main": [[{"node": "Check Redis Deduplication", "type": "main", "index": 0}]]}
        },
    }
    wf = parse_workflow_json(raw_wf)
    findings = D04UnguardedWebhook().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D05: Orphan Nodes and Missing Triggers
# ==========================================
def test_d05_positive_orphan_node_and_missing_trigger():
    raw_wf = {
        "nodes": [
            {"name": "Action Only", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D05OrphanNodes().check(wf, WorkflowGraph(wf))
    # Should flag missing trigger AND orphan node
    rule_ids = [f.rule_id for f in findings]
    assert rule_ids == ["D05", "D05"]


def test_d05_negative_connected_workflow():
    raw_wf = {
        "nodes": [
            {"name": "Manual", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "Action", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {"Manual": {"main": [[{"node": "Action", "type": "main", "index": 0}]]}},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D05OrphanNodes().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D06: Uncontrolled Cycles
# ==========================================
def test_d06_positive_infinite_cycle():
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "Node A", "type": "n8n-nodes-base.set"},
            {"name": "Node B", "type": "n8n-nodes-base.set"},
        ],
        "connections": {
            "Trigger": {"main": [[{"node": "Node A", "type": "main", "index": 0}]]},
            "Node A": {"main": [[{"node": "Node B", "type": "main", "index": 0}]]},
            "Node B": {"main": [[{"node": "Node A", "type": "main", "index": 0}]]},
        },
    }
    wf = parse_workflow_json(raw_wf)
    findings = D06UncontrolledCycles().check(wf, WorkflowGraph(wf))
    assert len(findings) >= 1
    assert findings[0].rule_id == "D06"


def test_d06_negative_bounded_cycle_with_split_in_batches():
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "Batch Loop", "type": "n8n-nodes-base.splitInBatches"},
            {"name": "Process Item", "type": "n8n-nodes-base.set"},
        ],
        "connections": {
            "Trigger": {"main": [[{"node": "Batch Loop", "type": "main", "index": 0}]]},
            "Batch Loop": {"main": [[{"node": "Process Item", "type": "main", "index": 0}]]},
            "Process Item": {"main": [[{"node": "Batch Loop", "type": "main", "index": 0}]]},
        },
    }
    wf = parse_workflow_json(raw_wf)
    findings = D06UncontrolledCycles().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D07: Unguarded LLM-to-Action Path
# ==========================================
def test_d07_positive_unguarded_llm_to_action():
    raw_wf = {
        "nodes": [
            {"name": "AI Agent", "type": "@n8n/n8n-nodes-langchain.agent"},
            {"name": "Direct Slack Post", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {
            "AI Agent": {"main": [[{"node": "Direct Slack Post", "type": "main", "index": 0}]]}
        },
    }
    wf = parse_workflow_json(raw_wf)
    findings = D07UnguardedLlmAction().check(wf, WorkflowGraph(wf))
    assert len(findings) == 1
    assert findings[0].rule_id == "D07"


def test_d07_negative_guarded_with_if_node():
    raw_wf = {
        "nodes": [
            {"name": "AI Agent", "type": "@n8n/n8n-nodes-langchain.agent"},
            {"name": "Validate Output", "type": "n8n-nodes-base.if"},
            {"name": "Slack Post", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {
            "AI Agent": {"main": [[{"node": "Validate Output", "type": "main", "index": 0}]]},
            "Validate Output": {"main": [[{"node": "Slack Post", "type": "main", "index": 0}]]},
        },
    }
    wf = parse_workflow_json(raw_wf)
    findings = D07UnguardedLlmAction().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D08: Sensitive Data Flow
# ==========================================
def test_d08_positive_sensitive_data_in_sink():
    raw_wf = {
        "nodes": [
            {
                "name": "External Webhook Sink",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "body": "={{ $json.user_password }}",
                },
            }
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D08SensitiveDataFlow().check(wf, WorkflowGraph(wf))
    assert len(findings) == 1
    assert findings[0].rule_id == "D08"


def test_d08_negative_safe_fields():
    raw_wf = {
        "nodes": [
            {
                "name": "External Webhook Sink",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "body": "={{ $json.username }}",
                },
            }
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D08SensitiveDataFlow().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D09: Risky Code-Node Patterns
# ==========================================
def test_d09_positive_eval_and_child_process():
    raw_wf = {
        "nodes": [
            {
                "name": "Dangerous Code",
                "type": "n8n-nodes-base.code",
                "parameters": {
                    "jsCode": "const res = eval($input.first().json.cmd);",
                },
            }
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D09RiskyCode().check(wf, WorkflowGraph(wf))
    assert len(findings) == 1
    assert findings[0].rule_id == "D09"


def test_d09_negative_pure_data_transformation():
    raw_wf = {
        "nodes": [
            {
                "name": "Safe Code",
                "type": "n8n-nodes-base.code",
                "parameters": {
                    "jsCode": "return $input.all().map(item => ({ json: { count: item.json.count * 2 } }));",
                },
            }
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D09RiskyCode().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D10: Unknown Node Types & Invalid TypeVersion
# ==========================================
def test_d10_positive_bogus_node_type_and_negative_version():
    raw_wf = {
        "nodes": [
            {"name": "Bogus Type", "type": "hallucinated_node_without_namespace", "typeVersion": 1},
            {"name": "Bad Version", "type": "n8n-nodes-base.httpRequest", "typeVersion": -1},
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D10UnknownNodeTypes().check(wf, WorkflowGraph(wf))
    assert len(findings) == 2
    assert all(f.rule_id == "D10" for f in findings)


def test_d10_negative_valid_packages_and_versions():
    raw_wf = {
        "nodes": [
            {"name": "Valid Standard", "type": "n8n-nodes-base.httpRequest", "typeVersion": 4.1},
            {"name": "Valid LangChain", "type": "@n8n/n8n-nodes-langchain.agent", "typeVersion": 1},
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D10UnknownNodeTypes().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D11: Disabled Nodes on Active Path
# ==========================================
def test_d11_positive_disabled_node_blocking_flow():
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "Disabled Transform", "type": "n8n-nodes-base.set", "disabled": True},
            {"name": "Final Action", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {
            "Trigger": {"main": [[{"node": "Disabled Transform", "type": "main", "index": 0}]]},
            "Disabled Transform": {"main": [[{"node": "Final Action", "type": "main", "index": 0}]]},
        },
    }
    wf = parse_workflow_json(raw_wf)
    findings = D11DisabledNodesOnPath().check(wf, WorkflowGraph(wf))
    assert len(findings) == 1
    assert findings[0].rule_id == "D11"


def test_d11_negative_disabled_leaf_or_enabled_node():
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "Enabled Transform", "type": "n8n-nodes-base.set", "disabled": False},
            {"name": "Final Action", "type": "n8n-nodes-base.slack"},
            {"name": "Disabled Leaf", "type": "n8n-nodes-base.slack", "disabled": True},
        ],
        "connections": {
            "Trigger": {
                "main": [
                    [
                        {"node": "Enabled Transform", "type": "main", "index": 0},
                        {"node": "Disabled Leaf", "type": "main", "index": 0},
                    ]
                ]
            },
            "Enabled Transform": {"main": [[{"node": "Final Action", "type": "main", "index": 0}]]},
        },
    }
    wf = parse_workflow_json(raw_wf)
    findings = D11DisabledNodesOnPath().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# Rule D12: Broken Expression References
# ==========================================
def test_d12_positive_broken_node_reference():
    raw_wf = {
        "nodes": [
            {"name": "Existing Node", "type": "n8n-nodes-base.set"},
            {
                "name": "Consumer",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "token": "={{ $node['Deleted Node'].json.key }}",
                },
            },
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D12BrokenExpressionReferences().check(wf, WorkflowGraph(wf))
    assert len(findings) == 1
    assert findings[0].rule_id == "D12"


def test_d12_negative_valid_node_references():
    raw_wf = {
        "nodes": [
            {"name": "Existing Node", "type": "n8n-nodes-base.set"},
            {
                "name": "Consumer",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "token": "={{ $node['Existing Node'].json.key }}",
                },
            },
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    findings = D12BrokenExpressionReferences().check(wf, WorkflowGraph(wf))
    assert len(findings) == 0


# ==========================================
# RuleEngine All-in-One Execution Test
# ==========================================
def test_rule_engine_full_run():
    engine = RuleEngine()
    assert len(engine.rules) == 12

    # A workflow containing both D01 and D03
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {
                "name": "Mutating HTTP",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {"method": "POST", "url": "https://api.example.com"},
            },
        ],
        "connections": {"Trigger": {"main": [[{"node": "Mutating HTTP", "type": "main", "index": 0}]]}},
    }
    wf = parse_workflow_json(raw_wf)
    findings = engine.run(wf)
    rule_ids = {f.rule_id for f in findings}
    assert "D01" in rule_ids
    assert "D03" in rule_ids
