"""Unit tests for WorkflowGraph construction, traversals, and cycle detection."""

from flowlint.parser.graph import NodeCategory, WorkflowGraph
from flowlint.parser.parser import parse_workflow_json


def test_graph_construction_with_ai_and_sticky_notes():
    raw_wf = {
        "nodes": [
            {"name": "Webhook", "type": "n8n-nodes-base.webhook"},
            {"name": "Sticky Note", "type": "n8n-nodes-base.stickyNote"},
            {"name": "AI Agent", "type": "@n8n/n8n-nodes-langchain.agent"},
            {"name": "OpenAI Model", "type": "@n8n/n8n-nodes-langchain.lmChatOpenAi"},
            {"name": "Slack", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {
            "Webhook": {
                "main": [[{"node": "AI Agent", "type": "main", "index": 0}]]
            },
            "OpenAI Model": {
                "ai_languageModel": [[{"node": "AI Agent", "type": "ai_languageModel", "index": 0}]]
            },
            "AI Agent": {
                "main": [[{"node": "Slack", "type": "main", "index": 0}]]
            },
        },
    }

    wf = parse_workflow_json(raw_wf)
    wg = WorkflowGraph(wf)

    # 1. Check categories
    assert wg.graph.nodes["Webhook"]["category"] == NodeCategory.TRIGGER
    assert wg.graph.nodes["Sticky Note"]["category"] == NodeCategory.NOTE
    assert wg.graph.nodes["AI Agent"]["category"] == NodeCategory.AI_AGENT
    assert wg.graph.nodes["OpenAI Model"]["category"] == NodeCategory.AI_SUBGRAPH
    assert wg.graph.nodes["Slack"]["category"] == NodeCategory.ACTION

    # 2. Check execution graph excludes notes by default
    exec_digraph = wg.get_execution_digraph(include_notes=False)
    assert "Sticky Note" not in exec_digraph
    assert "Webhook" in exec_digraph
    assert "AI Agent" in exec_digraph
    assert "Slack" in exec_digraph

    # 3. Triggers
    assert wg.triggers == ["Webhook"]

    # 4. Unreachable functional nodes (none should be unreachable here)
    unreachable = wg.get_unreachable_nodes()
    # OpenAI Model is connected via ai_languageModel, not main execution, but not a note
    assert "Slack" not in unreachable
    assert "AI Agent" not in unreachable


def test_cycle_detection():
    # Build a cyclic workflow A -> B -> C -> A
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "Node A", "type": "n8n-nodes-base.set"},
            {"name": "Node B", "type": "n8n-nodes-base.httpRequest"},
            {"name": "Node C", "type": "n8n-nodes-base.if"},
        ],
        "connections": {
            "Trigger": {"main": [[{"node": "Node A", "type": "main", "index": 0}]]},
            "Node A": {"main": [[{"node": "Node B", "type": "main", "index": 0}]]},
            "Node B": {"main": [[{"node": "Node C", "type": "main", "index": 0}]]},
            "Node C": {"main": [[{"node": "Node A", "type": "main", "index": 0}]]},
        },
    }

    wf = parse_workflow_json(raw_wf)
    wg = WorkflowGraph(wf)

    cycles = wg.get_cycles()
    assert len(cycles) > 0
    cycle_nodes = set(cycles[0])
    assert {"Node A", "Node B", "Node C"}.issubset(cycle_nodes)


def test_orphan_node_detection():
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "Connected Action", "type": "n8n-nodes-base.httpRequest"},
            {"name": "Orphan Action", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {
            "Trigger": {"main": [[{"node": "Connected Action", "type": "main", "index": 0}]]},
        },
    }

    wf = parse_workflow_json(raw_wf)
    wg = WorkflowGraph(wf)

    unreachable = wg.get_unreachable_nodes()
    assert "Orphan Action" in unreachable
    assert "Connected Action" not in unreachable
