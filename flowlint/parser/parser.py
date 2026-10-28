"""Defensive workflow parser and structural validator for n8n JSON files.

Handles malformed data, schema evolutions, and produces structured error codes
for auditability and reject logging.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow

logger = logging.getLogger(__name__)


class WorkflowParseError(Exception):
    """Custom exception raised when workflow parsing fails with a structured reason code."""

    def __init__(self, reason_code: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(f"[{reason_code}] {message}")
        self.reason_code = reason_code
        self.message = message
        self.details = details or {}


def validate_workflow_structure(data: Any) -> Tuple[bool, Optional[str]]:
    """Validate that raw parsed data satisfies the minimum viable n8n workflow contract.
    
    Returns:
        (is_valid: bool, reason_code: Optional[str])
    """
    if data is None:
        return False, "empty_data"

    if not isinstance(data, dict):
        return False, "not_dict_object"

    if "nodes" not in data:
        return False, "missing_nodes"

    if not isinstance(data["nodes"], list):
        return False, "nodes_not_list"

    if len(data["nodes"]) == 0:
        return False, "zero_nodes"

    if "connections" not in data:
        return False, "missing_connections"

    if not isinstance(data["connections"], dict):
        return False, "connections_not_dict"

    return True, None


def parse_workflow_json(raw_json: Union[str, Dict[str, Any]], source_name: str = "<memory>") -> Workflow:
    """Parse JSON string or dictionary into a validated Workflow model defensively."""
    if isinstance(raw_json, str):
        if not raw_json.strip():
            raise WorkflowParseError("empty_file", f"Workflow data in '{source_name}' is empty.")
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as e:
            raise WorkflowParseError(
                "invalid_json",
                f"Failed to parse JSON in '{source_name}': {e.msg} at line {e.lineno}",
                {"lineno": e.lineno, "colno": e.colno},
            ) from e
    else:
        data = raw_json

    is_valid, reason = validate_workflow_structure(data)
    if not is_valid:
        raise WorkflowParseError(
            reason or "schema_mismatch",
            f"File '{source_name}' does not meet minimum n8n workflow requirements: {reason}",
            {"reason": reason},
        )

    # Check for unrecognized top-level keys for academic provenance logging
    known_keys = {
        "nodes", "connections", "settings", "id", "name", "active",
        "meta", "pinData", "tags", "versionId", "staticData"
    }
    unknown_keys = set(data.keys()) - known_keys
    if unknown_keys:
        logger.debug(f"Unrecognized top-level keys in '{source_name}': {unknown_keys}")

    try:
        return Workflow.model_validate(data)
    except Exception as e:
        raise WorkflowParseError(
            "model_validation_failed",
            f"Failed to validate workflow schema for '{source_name}': {str(e)}",
            {"validation_error": str(e)},
        ) from e


def parse_workflow_file(file_path: Union[str, Path]) -> Workflow:
    """Read and defensively parse an n8n workflow JSON file from disk."""
    path = Path(file_path)
    if not path.is_file():
        raise WorkflowParseError("file_not_found", f"Workflow file does not exist: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        raise WorkflowParseError("file_read_error", f"Could not read file {path}: {e}") from e

    return parse_workflow_json(raw_text, source_name=path.name)


def load_and_build_graph(file_path: Union[str, Path]) -> Tuple[Workflow, WorkflowGraph]:
    """Convenience function to parse workflow and construct its NetworkX graph."""
    workflow = parse_workflow_file(file_path)
    graph = WorkflowGraph(workflow)
    return workflow, graph
