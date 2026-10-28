"""Defensive Pydantic models for n8n workflow JSON structures.

These models handle variations across n8n schema versions (0.x to 1.x+),
preserving all metadata while providing typed representations for analysis.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, ConfigDict, Field, model_validator

logger = logging.getLogger(__name__)


class ConnectionTarget(BaseModel):
    """Represents a connection endpoint inside n8n's connections mapping."""
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    node: str = Field(..., description="Target node display name")
    type: str = Field(default="main", description="Connection type, e.g. 'main', 'ai_languageModel'")
    index: int = Field(default=0, description="Target input port index")


class Node(BaseModel):
    """Represents a single node in an n8n workflow."""
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    name: str = Field(..., description="Display name of the node (unique within workflow)")
    type: str = Field(..., description="Package and node identifier, e.g. 'n8n-nodes-base.httpRequest'")
    id: Optional[Union[str, int]] = Field(None, description="Unique UUID or integer ID of the node")
    type_version: Optional[Union[float, int, str]] = Field(
        default=1, alias="typeVersion", description="Node type version number"
    )
    position: Optional[Any] = Field(default=None, description="Visual canvas coordinates [x, y]")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Configured node parameters")
    credentials: Optional[Dict[str, Any]] = Field(default=None, description="Credential references")
    disabled: bool = Field(default=False, description="Whether node execution is disabled")
    
    # Error handling attributes
    on_error: Optional[str] = Field(
        default=None, alias="onError", description="'continueRegularOutput', 'continueErrorOutput', 'stopWorkflow'"
    )
    continue_on_fail: Optional[bool] = Field(
        default=None, alias="continueOnFail", description="Legacy continueOnFail flag"
    )
    retry_on_fail: Optional[bool] = Field(
        default=None, alias="retryOnFail", description="Whether to retry node on failure"
    )
    max_tries: Optional[int] = Field(
        default=None, alias="maxTries", description="Maximum retry attempts"
    )
    wait_between_tries: Optional[int] = Field(
        default=None, alias="waitBetweenTries", description="Milliseconds to wait between retry attempts"
    )
    
    always_output_data: Optional[bool] = Field(
        default=None, alias="alwaysOutputData", description="Pass empty items if input was empty"
    )
    execute_once: Optional[bool] = Field(
        default=None, alias="executeOnce", description="Execute only once for all items"
    )
    notes: Optional[str] = Field(default=None, description="User note annotation")
    webhook_id: Optional[str] = Field(default=None, alias="webhookId", description="Webhook unique identifier")

    @property
    def has_retry_protection(self) -> bool:
        """Check if node is configured to automatically retry transient failures."""
        return bool(self.retry_on_fail and (self.max_tries is None or self.max_tries > 1))

    @property
    def has_error_handling(self) -> bool:
        """Check if node has explicit error handling or recovery configuration."""
        if self.has_retry_protection:
            return True
        if self.on_error in ("continueRegularOutput", "continueErrorOutput"):
            return True
        if self.continue_on_fail is True:
            return True
        return False

    @property
    def is_sticky_note(self) -> bool:
        """Check if node is a non-executing canvas sticky note."""
        return self.type == "n8n-nodes-base.stickyNote"

    @property
    def is_trigger(self) -> bool:
        """Check if node functions as an entry-point trigger for execution."""
        t_lower = self.type.lower()
        return any(
            trigger_kw in t_lower
            for trigger_kw in ("trigger", "webhook", "cron", "interval", "poll")
        )

    @property
    def is_ai_node(self) -> bool:
        """Check if node belongs to n8n LangChain / AI agent integration."""
        return "@n8n/n8n-nodes-langchain" in self.type or "langchain" in self.type.lower()


class WorkflowSettings(BaseModel):
    """Workflow-level execution and operational settings."""
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    error_workflow: Optional[str] = Field(
        default=None, alias="errorWorkflow", description="Designated workflow ID to trigger on error"
    )
    execution_order: Optional[str] = Field(
        default=None, alias="executionOrder", description="Execution order engine ('v0' or 'v1')"
    )
    timezone: Optional[str] = Field(default=None, description="Timezone for scheduled executions")
    save_data_error_execution: Optional[str] = Field(
        default=None, alias="saveDataErrorExecution", description="Data retention policy for errors"
    )


class Workflow(BaseModel):
    """Structured representation of an n8n workflow document."""
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    nodes: List[Node] = Field(default_factory=list, description="Array of node configurations")
    connections: Dict[str, Dict[str, List[List[ConnectionTarget]]]] = Field(
        default_factory=dict, description="Connection mapping keyed by source node name"
    )
    settings: Optional[WorkflowSettings] = Field(default=None, description="Workflow execution settings")
    id: Optional[Union[str, int]] = Field(default=None, description="Workflow identifier")
    name: Optional[str] = Field(default=None, description="Workflow display title")
    active: Optional[bool] = Field(default=None, description="Whether workflow is activated")
    meta: Optional[Dict[str, Any]] = Field(default=None, description="Export metadata")
    pin_data: Optional[Dict[str, Any]] = Field(default=None, alias="pinData", description="Pinned test data")
    tags: Optional[Any] = Field(default=None, description="Associated tag labels")
    version_id: Optional[str] = Field(default=None, alias="versionId", description="Version identifier")

    @model_validator(mode="before")
    @classmethod
    def normalize_connections(cls, data: Any) -> Any:
        """Defensively normalize connection dictionaries that may be malformed or non-standard."""
        if not isinstance(data, dict):
            return data
        raw_conns = data.get("connections")
        if not isinstance(raw_conns, dict):
            return data

        normalized_conns: Dict[str, Dict[str, List[List[Dict[str, Any]]]]] = {}
        for src_node, conn_types in raw_conns.items():
            if not isinstance(conn_types, dict):
                continue
            normalized_conns[src_node] = {}
            for c_type, outputs in conn_types.items():
                if not isinstance(outputs, list):
                    continue
                normalized_outputs: List[List[Dict[str, Any]]] = []
                for out_slot in outputs:
                    if not isinstance(out_slot, list):
                        continue
                    slot_targets: List[Dict[str, Any]] = []
                    for target in out_slot:
                        if isinstance(target, dict) and "node" in target:
                            slot_targets.append({
                                "node": str(target["node"]),
                                "type": str(target.get("type", c_type)),
                                "index": int(target.get("index", 0)),
                            })
                    normalized_outputs.append(slot_targets)
                normalized_conns[src_node][c_type] = normalized_outputs
        data["connections"] = normalized_conns
        return data

    @property
    def node_map(self) -> Dict[str, Node]:
        """Map of node names to Node models."""
        return {node.name: node for node in self.nodes}

    def get_node(self, name: str) -> Optional[Node]:
        """Retrieve node by name."""
        return self.node_map.get(name)

    def get_node_index(self, name: str) -> Optional[int]:
        """Find the 0-indexed position of a node in the workflow.nodes list."""
        for idx, node in enumerate(self.nodes):
            if node.name == name:
                return idx
        return None

    @property
    def has_global_error_handler(self) -> bool:
        """Check if the workflow is protected by an errorWorkflow setting or an errorTrigger node."""
        if self.settings and self.settings.error_workflow:
            return True
        for node in self.nodes:
            if node.type == "n8n-nodes-base.errorTrigger" and not node.disabled:
                return True
        return False
