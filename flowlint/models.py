"""Core data models for FlowLint findings and reporting.

This module defines the Finding schema and SARIF export functionality.
All structures are designed for rigorous, reproducible evaluation in academic research.
"""

from __future__ import annotations

import json
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    """Defect severity levels aligned with standard static analysis conventions."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def to_sarif_level(self) -> str:
        """Map FlowLint severity to SARIF v2.1.0 level."""
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


class Finding(BaseModel):
    """Represents a single static analysis finding or defect.
    
    Attributes:
        rule_id: Unique identifier for the defect rule (e.g., 'D01', 'D02').
        severity: Defect severity classification.
        node_name: The name of the node where the finding was detected.
        node_id: The UUID or surrogate identifier of the node (if available).
        message: Human-readable explanation of why this is a defect.
        evidence: Concrete evidence dictionary (e.g., raw parameters, AST path, taint chain).
        location_path: RFC 6901 JSON pointer to the defect location (e.g., '/nodes/0/parameters/url').
        suggested_fix_hint: Actionable guidance on how this defect should be repaired.
    """
    rule_id: str = Field(..., description="Defect class identifier, e.g., 'D01'")
    severity: Severity = Field(..., description="Defect severity rating")
    node_name: str = Field(..., description="Display name of the flagged node")
    node_id: Optional[str] = Field(None, description="UUID or surrogate ID of the flagged node")
    message: str = Field(..., description="Explanation of the defect")
    evidence: Dict[str, Any] = Field(default_factory=dict, description="Diagnostic evidence")
    location_path: str = Field(..., description="RFC 6901 JSON pointer to defect location")
    suggested_fix_hint: str = Field(..., description="Proposed corrective guidance")

    @field_validator("location_path")
    @classmethod
    def validate_json_pointer(cls, v: str) -> str:
        """Ensure location_path starts with '/' as required by RFC 6901."""
        if v and not v.startswith("/"):
            return f"/{v}"
        return v or "/"

    def to_dict(self) -> Dict[str, Any]:
        """Serialize finding to standard dictionary."""
        data = self.model_dump()
        data["severity"] = self.severity.value
        return data


def findings_to_sarif(
    findings: List[Finding],
    workflow_path: Optional[str | Path] = None,
    tool_name: str = "FlowLint",
    tool_version: str = "0.1.0",
) -> Dict[str, Any]:
    """Convert a collection of FlowLint findings into standard SARIF v2.1.0 JSON format.
    
    SARIF (Static Analysis Results Interchange Format) ensures machine-comparability
    against other academic and industry static analysis tools.
    """
    target_uri = str(workflow_path) if workflow_path else "workflow.json"

    # Collect unique rules
    rule_map: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        if f.rule_id not in rule_map:
            rule_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f"Rule {f.rule_id}"},
                "defaultConfiguration": {
                    "level": f.severity.to_sarif_level()
                }
            }

    sarif_results: List[Dict[str, Any]] = []
    for f in findings:
        sarif_results.append({
            "ruleId": f.rule_id,
            "level": f.severity.to_sarif_level(),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": target_uri},
                    },
                    "logicalLocations": [
                        {
                            "name": f.node_name,
                            "kind": "element",
                            "fullyQualifiedName": f"{target_uri}#{f.location_path}",
                        }
                    ],
                }
            ],
            "properties": {
                "nodeId": f.node_id,
                "nodeName": f.node_name,
                "jsonPointer": f.location_path,
                "suggestedFixHint": f.suggested_fix_hint,
                "evidence": f.evidence,
            },
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://github.com/flowlint/flowlint",
                        "rules": list(rule_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
