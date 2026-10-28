"""Additional edge-case tests for the parser, graph, and expression engines."""

from flowlint.parser.expressions import extract_node_references_from_parameters
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.parser import parse_workflow_json


def test_multibranch_connections():
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
            {"name": "If Node", "type": "n8n-nodes-base.if"},
            {"name": "True Branch", "type": "n8n-nodes-base.httpRequest"},
            {"name": "False Branch", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {
            "Trigger": {"main": [[{"node": "If Node", "type": "main", "index": 0}]]},
            "If Node": {
                "main": [
                    [{"node": "True Branch", "type": "main", "index": 0}],
                    [{"node": "False Branch", "type": "main", "index": 0}],
                ]
            },
        },
    }

    wf = parse_workflow_json(raw_wf)
    wg = WorkflowGraph(wf)
    exec_graph = wg.get_execution_digraph()

    assert exec_graph.has_edge("If Node", "True Branch")
    assert exec_graph.has_edge("If Node", "False Branch")
    assert len(wg.get_unreachable_nodes()) == 0


def test_dangling_connection_nodes_handled_defensively():
    # A workflow where connections reference a node not present in nodes array
    raw_wf = {
        "nodes": [
            {"name": "Trigger", "type": "n8n-nodes-base.manualTrigger"},
        ],
        "connections": {
            "Trigger": {"main": [[{"node": "Ghost Node", "type": "main", "index": 0}]]},
            "NonExistentSource": {"main": [[{"node": "Trigger", "type": "main", "index": 0}]]},
        },
    }

    wf = parse_workflow_json(raw_wf)
    wg = WorkflowGraph(wf)

    # Graph should build without throwing an unhandled KeyError
    assert "Ghost Node" in wg.graph
    assert "NonExistentSource" in wg.graph
    assert wg.graph.nodes["Ghost Node"]["type"] == "UNKNOWN_DANGLING"


def test_broken_expression_references_detection():
    raw_wf = {
        "nodes": [
            {"name": "RealNode", "type": "n8n-nodes-base.set"},
            {
                "name": "ConsumerNode",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "header": "={{ $node[\"MissingNode\"].json.token }}",
                    "url": "={{ $('AnotherMissingNode').item.json.endpoint }}",
                    "valid": "={{ $node[\"RealNode\"].json.status }}",
                },
            },
        ],
        "connections": {},
    }

    wf = parse_workflow_json(raw_wf)
    wg = WorkflowGraph(wf)

    deps = wg.get_expression_dependencies()
    assert "ConsumerNode" in deps
    referenced = deps["ConsumerNode"]
    assert "MissingNode" in referenced
    assert "AnotherMissingNode" in referenced
    assert "RealNode" in referenced

    # Verify which references are broken
    valid_names = set(wf.node_map.keys())
    broken_refs = referenced - valid_names
    assert broken_refs == {"MissingNode", "AnotherMissingNode"}
