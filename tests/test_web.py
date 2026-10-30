"""Tests for the FlowLint interactive web service."""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from flowlint.web.app import app


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def sample_workflow():
    return {
        "name": "Test Web Workflow",
        "nodes": [
            {
                "id": "1",
                "name": "Webhook Trigger",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 1,
                "position": [100, 200],
                "parameters": {"path": "test-webhook", "httpMethod": "POST"},
            },
            {
                "id": "2",
                "name": "Execute Command",
                "type": "n8n-nodes-base.executeCommand",
                "typeVersion": 1,
                "position": [300, 200],
                "parameters": {
                    "command": "cat {{$node[\"Webhook Trigger\"].json[\"body\"][\"filename\"]}}"
                },
            },
        ],
        "connections": {
            "Webhook Trigger": {
                "main": [
                    [{"node": "Execute Command", "type": "main", "index": 0}]
                ]
            }
        },
    }


def test_index_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "Workflow Sentinel" in response.text
    assert "<!DOCTYPE html>" in response.text


def test_api_status(client):
    response = client.get("/api/status")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "online"
    assert data["rules_count"] >= 12
    assert any(r["id"] == "D08" for r in data["rules"])


def test_api_scan(client, sample_workflow):
    response = client.post("/api/scan", json={"workflow": sample_workflow, "include_dataflow": True})
    assert response.status_code == 200
    data = response.json()
    assert data["workflow_name"] == "Test Web Workflow"
    assert data["nodes_count"] == 2
    assert data["edges_count"] == 1
    assert data["total_findings"] >= 1
    assert "graph" in data
    assert len(data["graph"]["nodes"]) == 2
    assert "sarif" in data
    assert len(data["taint_chains"]) >= 1


def test_api_scan_invalid_workflow(client):
    response = client.post("/api/scan", json={"workflow": {"invalid": "shape"}})
    assert response.status_code == 400


def test_api_repair(client, sample_workflow):
    # Rule D02: Missing Error Handler
    response = client.post(
        "/api/repair",
        json={
            "workflow": sample_workflow,
            "rule_id": "D02",
            "node_name": "Execute Command",
            "fixer": "deterministic",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["target_rule_id"] == "D02"
    assert data["target_node_name"] == "Execute Command"
    assert data["is_success"] is True
    assert len(data["applied_patch"]) > 0


def test_api_samples(client):
    response = client.get("/api/samples")
    assert response.status_code == 200
    data = response.json()
    assert "real_samples" in data
    assert "synthetic_mutants" in data


def test_api_stats(client):
    response = client.get("/api/stats")
    assert response.status_code == 200
    data = response.json()
    assert "corpus_metrics" in data
    assert data["corpus_metrics"]["unique_clean_workflows"] == 9120
    assert len(data["provenance_classes"]) >= 5


def test_api_eval(client):
    response = client.get("/api/eval")
    assert response.status_code == 200
    data = response.json()
    assert "synthetic_benchmarks" in data
    bench = data["synthetic_benchmarks"]
    assert "flowlint" in bench
    assert bench["flowlint"]["overall_metrics"]["recall"] >= 0.80

