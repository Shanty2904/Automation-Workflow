"""Unit tests for the defensive workflow parser and expression extractor."""

import json
from pathlib import Path
import pytest

from flowlint.parser.expressions import (
    extract_all_expressions,
    extract_env_vars_from_parameters,
    extract_node_references_from_parameters,
)
from flowlint.parser.parser import (
    WorkflowParseError,
    parse_workflow_file,
    parse_workflow_json,
    validate_workflow_structure,
)


def test_validate_workflow_structure_reason_codes():
    assert validate_workflow_structure(None) == (False, "empty_data")
    assert validate_workflow_structure([]) == (False, "not_dict_object")
    assert validate_workflow_structure({}) == (False, "missing_nodes")
    assert validate_workflow_structure({"nodes": "not-a-list"}) == (False, "nodes_not_list")
    assert validate_workflow_structure({"nodes": []}) == (False, "zero_nodes")
    assert validate_workflow_structure({"nodes": [{"name": "A", "type": "test"}]}) == (
        False,
        "missing_connections",
    )
    assert validate_workflow_structure(
        {"nodes": [{"name": "A", "type": "test"}], "connections": "not-a-dict"}
    ) == (False, "connections_not_dict")
    assert validate_workflow_structure(
        {"nodes": [{"name": "A", "type": "test"}], "connections": {}}
    ) == (True, None)


def test_parse_invalid_json():
    with pytest.raises(WorkflowParseError) as exc_info:
        parse_workflow_json("{invalid json")
    assert exc_info.value.reason_code == "invalid_json"

    with pytest.raises(WorkflowParseError) as exc_info:
        parse_workflow_json("")
    assert exc_info.value.reason_code == "empty_file"


def test_parse_real_samples():
    samples_dir = Path("data/samples")
    assert samples_dir.exists()
    sample_files = list(samples_dir.glob("*.json"))
    assert len(sample_files) > 0, "Expected samples in data/samples/"

    for sample_path in sample_files:
        wf = parse_workflow_file(sample_path)
        assert len(wf.nodes) > 0
        assert isinstance(wf.connections, dict)
        # Verify node_map consistency
        assert len(wf.node_map) <= len(wf.nodes)
        for node in wf.nodes:
            assert wf.get_node(node.name) is not None


def test_expression_and_reference_extraction():
    params = {
        "url": "https://api.example.com",
        "header": "Bearer ={{ $node[\"Auth Node\"].json.token }}",
        "payload": {
            "query": "={{ $('Search Node').item.json.query }}",
            "env_secret": "={{ $env.SECRET_KEY }}",
            "fallback": "={{ $node.LegacyNode.json.data }}",
        },
    }

    exprs = extract_all_expressions(params)
    assert len(exprs) == 4

    refs = extract_node_references_from_parameters(params)
    assert "Auth Node" in refs
    assert "Search Node" in refs
    assert "LegacyNode" in refs

    env_vars = extract_env_vars_from_parameters(params)
    assert "SECRET_KEY" in env_vars


def test_node_error_handling_properties():
    raw_wf = {
        "nodes": [
            {
                "name": "Node A",
                "type": "n8n-nodes-base.httpRequest",
                "retryOnFail": True,
                "maxTries": 3,
            },
            {
                "name": "Node B",
                "type": "n8n-nodes-base.httpRequest",
                "onError": "continueRegularOutput",
            },
            {
                "name": "Node C",
                "type": "n8n-nodes-base.httpRequest",
                "continueOnFail": True,
            },
            {
                "name": "Node D",
                "type": "n8n-nodes-base.httpRequest",
            },
        ],
        "connections": {},
    }
    wf = parse_workflow_json(raw_wf)
    assert wf.get_node("Node A").has_error_handling is True
    assert wf.get_node("Node A").has_retry_protection is True

    assert wf.get_node("Node B").has_error_handling is True
    assert wf.get_node("Node B").has_retry_protection is False

    assert wf.get_node("Node C").has_error_handling is True
    assert wf.get_node("Node D").has_error_handling is False
