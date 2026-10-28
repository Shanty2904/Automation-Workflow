"""Graph abstraction for n8n workflows built on NetworkX.

Constructs a directed graph representing execution flows and LangChain AI subgraphs.
Separates functional workflow nodes from visual artifacts (e.g., sticky notes).
"""

from __future__ import annotations

import logging
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple

import networkx as nx

from flowlint.parser.expressions import extract_node_references_from_parameters
from flowlint.parser.models import Node, Workflow

logger = logging.getLogger(__name__)


class NodeCategory(str, Enum):
    """Functional taxonomy of n8n node types."""
    TRIGGER = "TRIGGER"
    ACTION = "ACTION"
    TRANSFORM = "TRANSFORM"
    ROUTING = "ROUTING"
    AI_AGENT = "AI_AGENT"
    AI_SUBGRAPH = "AI_SUBGRAPH"
    ERROR_HANDLER = "ERROR_HANDLER"
    NOTE = "NOTE"
    UNKNOWN = "UNKNOWN"


def categorize_node(node: Node) -> NodeCategory:
    """Classify a node into its functional role based on type identifier."""
    t = node.type.lower()
    if node.is_sticky_note:
        return NodeCategory.NOTE
    if "errortrigger" in t or "stopanderror" in t:
        return NodeCategory.ERROR_HANDLER
    if "@n8n/n8n-nodes-langchain" in t or "langchain" in t:
        node_name_part = t.split(".")[-1]
        if any(agent_kw in node_name_part for agent_kw in ("agent", "chain")):
            return NodeCategory.AI_AGENT
        return NodeCategory.AI_SUBGRAPH
    if any(trig in t for trig in ("trigger", "webhook", "cron", "interval", "poll", "chattrigger")):
        return NodeCategory.TRIGGER
    if any(route in t for route in ("if", "switch", "filter", "merge", "splitinbatches", "noop")):
        return NodeCategory.ROUTING
    if any(trans in t for trans in ("code", "function", "set", "itemlists", "aggregate", "markdown")):
        return NodeCategory.TRANSFORM
    if any(act in t for act in ("httprequest", "slack", "gmail", "sheets", "postgres", "mysql", "telegram", "email")):
        return NodeCategory.ACTION
    return NodeCategory.UNKNOWN


class WorkflowGraph:
    """Directed multigraph representation of an n8n workflow."""

    def __init__(self, workflow: Workflow) -> None:
        self.workflow = workflow
        self.graph = nx.MultiDiGraph()
        self._build_graph()

    def _build_graph(self) -> None:
        """Construct graph nodes and directed edges from workflow structure."""
        # 1. Add all nodes with metadata
        for node in self.workflow.nodes:
            cat = categorize_node(node)
            self.graph.add_node(
                node.name,
                id=node.id,
                type=node.type,
                type_version=node.type_version,
                category=cat,
                disabled=node.disabled,
                has_error_handling=node.has_error_handling,
                has_retry=node.has_retry_protection,
                model=node,
            )

        # 2. Add connection edges
        for src_name, conn_types in self.workflow.connections.items():
            if src_name not in self.graph:
                # Source node mentioned in connections but not in nodes array
                self.graph.add_node(
                    src_name,
                    id=None,
                    type="UNKNOWN_DANGLING",
                    type_version=None,
                    category=NodeCategory.UNKNOWN,
                    disabled=False,
                    has_error_handling=False,
                    has_retry=False,
                    model=None,
                )

            for c_type, output_slots in conn_types.items():
                for out_idx, slot in enumerate(output_slots):
                    for target in slot:
                        tgt_name = target.node
                        if tgt_name not in self.graph:
                            self.graph.add_node(
                                tgt_name,
                                id=None,
                                type="UNKNOWN_DANGLING",
                                type_version=None,
                                category=NodeCategory.UNKNOWN,
                                disabled=False,
                                has_error_handling=False,
                                has_retry=False,
                                model=None,
                            )

                        edge_key = f"{c_type}:{out_idx}->{target.index}"
                        self.graph.add_edge(
                            src_name,
                            tgt_name,
                            key=edge_key,
                            conn_type=c_type,
                            source_output=out_idx,
                            target_input=target.index,
                            is_expression=False,
                        )

    def get_execution_digraph(self, include_notes: bool = False, include_disabled: bool = True) -> nx.DiGraph:
        """Generate a simplified DiGraph of main control flow for reachability and cycle checks."""
        digraph = nx.DiGraph()
        for n, data in self.graph.nodes(data=True):
            if not include_notes and data.get("category") == NodeCategory.NOTE:
                continue
            if not include_disabled and data.get("disabled") is True:
                continue
            digraph.add_node(n, **data)

        for u, v, data in self.graph.edges(data=True):
            if u in digraph and v in digraph:
                # Main execution edges
                if data.get("conn_type") == "main":
                    digraph.add_edge(u, v, **data)

        return digraph

    @property
    def triggers(self) -> List[str]:
        """List display names of all entry-point trigger nodes."""
        triggers: List[str] = []
        for n, data in self.graph.nodes(data=True):
            if data.get("category") == NodeCategory.TRIGGER:
                triggers.append(n)
        return triggers

    def get_unreachable_nodes(self) -> List[str]:
        """Identify functional nodes unreachable from any workflow trigger."""
        exec_graph = self.get_execution_digraph(include_notes=False, include_disabled=True)
        triggers = [t for t in self.triggers if t in exec_graph]

        if not triggers:
            # If no triggers exist, any non-note node with in-degree > 0 or in-degree == 0 is disconnected
            return [n for n in exec_graph.nodes() if exec_graph.nodes[n].get("category") != NodeCategory.NOTE]

        reachable: Set[str] = set()
        for t in triggers:
            reachable.add(t)
            reachable.update(nx.descendants(exec_graph, t))

        unreachable: List[str] = []
        for n, data in exec_graph.nodes(data=True):
            if n not in reachable and data.get("category") != NodeCategory.NOTE:
                unreachable.append(n)
        return unreachable

    def get_cycles(self) -> List[List[str]]:
        """Detect execution cycles in main control flow."""
        exec_graph = self.get_execution_digraph(include_notes=False, include_disabled=True)
        try:
            return list(nx.simple_cycles(exec_graph))
        except Exception as e:
            logger.warning(f"Failed to compute cycles: {e}")
            return []

    def get_expression_dependencies(self) -> Dict[str, Set[str]]:
        """Find implicit cross-node dependencies declared via parameter expressions."""
        deps: Dict[str, Set[str]] = {}
        for node in self.workflow.nodes:
            referenced = extract_node_references_from_parameters(node.parameters)
            if referenced:
                deps[node.name] = referenced
        return deps
