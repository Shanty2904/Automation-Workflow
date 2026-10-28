"""Data-Flow & Taint Propagation Engine for n8n workflows.

Propagates taint along execution graph edges and implicit cross-node
expression references, accounting for intervening sanitizers and generating
comprehensive provenance traces.
"""

from __future__ import annotations

import logging
from typing import Dict, List, Optional, Set, Tuple
import networkx as nx

from flowlint.dataflow.models import (
    SanitizerType,
    SinkType,
    TaintChain,
    TaintSanitizer,
    TaintSink,
    TaintSource,
    TaintTraceStep,
    TaintType,
)
from flowlint.dataflow.sanitizers import inspect_node_sanitizer
from flowlint.dataflow.sinks import find_taint_sinks
from flowlint.dataflow.sources import find_taint_sources
from flowlint.models import Finding
from flowlint.parser.expressions import (
    extract_all_expressions,
    extract_node_references_from_parameters,
)
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Node, Workflow

logger = logging.getLogger(__name__)


def is_taint_sink_compatible(taint_type: TaintType, sink_type: SinkType) -> bool:
    """Determine if a taint category poses a security risk when reaching a sink type."""
    # 1. PII and Credentials reaching external communication or execution sinks
    if taint_type in (TaintType.PII, TaintType.CREDENTIAL):
        return sink_type in (
            SinkType.EXTERNAL_NETWORK,
            SinkType.MESSAGING,
            SinkType.PRIVILEGED_EXECUTION,
            SinkType.DATABASE_MUTATION,
        )

    # 2. Untrusted input reaching privileged execution or database mutations
    if taint_type == TaintType.UNTRUSTED_INPUT:
        return sink_type in (
            SinkType.PRIVILEGED_EXECUTION,
            SinkType.DATABASE_MUTATION,
            SinkType.EXTERNAL_NETWORK,
        )

    # 3. AI/LLM outputs reaching execution, DB mutations, or external APIs
    if taint_type == TaintType.AI_GENERATED:
        return sink_type in (
            SinkType.PRIVILEGED_EXECUTION,
            SinkType.DATABASE_MUTATION,
            SinkType.EXTERNAL_NETWORK,
            SinkType.MESSAGING,
        )

    return False


class DataFlowEngine:
    """Inter-procedural dataflow and taint analysis engine for n8n workflows."""

    def __init__(self) -> None:
        pass

    def analyze(self, workflow: Workflow, graph: WorkflowGraph) -> List[TaintChain]:
        """Perform full taint propagation analysis across the workflow."""
        sources = find_taint_sources(workflow, graph)
        sinks = find_taint_sinks(workflow, graph)

        if not sources or not sinks:
            return []

        exec_graph = graph.get_execution_digraph(include_notes=False, include_disabled=False)
        expr_deps = graph.get_expression_dependencies()

        node_map: Dict[str, Node] = {n.name: n for n in workflow.nodes}
        chains: List[TaintChain] = []
        seen_chains: Set[Tuple[str, str, TaintType]] = set()

        for source in sources:
            for sink in sinks:
                # Check compatibility of taint and sink
                if not is_taint_sink_compatible(source.taint_type, sink.sink_type):
                    continue

                chain_key = (source.node_name, sink.node_name, source.taint_type)
                if chain_key in seen_chains:
                    continue

                # Case A: Source and Sink are the exact same node (e.g. HTTP Request referencing $env.SECRET or PII)
                if source.node_name == sink.node_name and source.taint_type in (TaintType.CREDENTIAL, TaintType.PII):
                    chain = TaintChain(
                        source=source,
                        sink=sink,
                        taint_type=source.taint_type,
                        path=[source.node_name],
                        trace_steps=[
                            TaintTraceStep(
                                node_name=source.node_name,
                                node_type=source.node_type,
                                step_type="source",
                                detail=source.description,
                            ),
                            TaintTraceStep(
                                node_name=sink.node_name,
                                node_type=sink.node_type,
                                step_type="sink",
                                detail=sink.description,
                            ),
                        ],
                        is_sanitized=False,
                        sanitizers=[],
                    )
                    chains.append(chain)
                    seen_chains.add(chain_key)
                    continue

                # Case B: Cross-Node Expression Dereference (Sink explicitly pulls from Source via $('Source')...)
                sink_refs = expr_deps.get(sink.node_name, set())
                is_direct_expr_ref = source.node_name in sink_refs

                # Case C: Control-Flow Reachability (Path in exec_graph from Source to Sink)
                has_path = nx.has_path(exec_graph, source.node_name, sink.node_name) if (
                    source.node_name in exec_graph and sink.node_name in exec_graph
                ) else False

                if not has_path and not is_direct_expr_ref:
                    # Neither control flow nor explicit expression connection
                    continue

                # Determine propagation path
                if has_path:
                    try:
                        path = nx.shortest_path(exec_graph, source.node_name, sink.node_name)
                    except Exception:
                        path = [source.node_name, sink.node_name]
                else:
                    path = [source.node_name, sink.node_name]

                # Inspect intermediate nodes for sanitization
                sanitizers_found: List[TaintSanitizer] = []
                intermediate_nodes = path[1:-1] if len(path) > 2 else []

                for inter_name in intermediate_nodes:
                    inter_node = node_map.get(inter_name)
                    if inter_node:
                        san = inspect_node_sanitizer(inter_node, source.taint_type)
                        if san:
                            sanitizers_found.append(san)

                is_sanitized = len(sanitizers_found) > 0

                # Build trace steps for publication/thesis auditing
                trace_steps: List[TaintTraceStep] = [
                    TaintTraceStep(
                        node_name=source.node_name,
                        node_type=source.node_type,
                        step_type="source",
                        detail=source.description,
                    )
                ]

                for inter_name in intermediate_nodes:
                    inter_node = node_map.get(inter_name)
                    node_type = inter_node.type if inter_node else "UNKNOWN"
                    matching_san = next((s for s in sanitizers_found if s.node_name == inter_name), None)
                    if matching_san:
                        trace_steps.append(
                            TaintTraceStep(
                                node_name=inter_name,
                                node_type=node_type,
                                step_type="sanitizer",
                                detail=matching_san.description,
                            )
                        )
                    else:
                        trace_steps.append(
                            TaintTraceStep(
                                node_name=inter_name,
                                node_type=node_type,
                                step_type="propagation",
                                detail=f"Data passed through intermediate node '{inter_name}' without sanitization.",
                            )
                        )

                trace_steps.append(
                    TaintTraceStep(
                        node_name=sink.node_name,
                        node_type=sink.node_type,
                        step_type="sink",
                        detail=sink.description,
                    )
                )

                expr_def = None
                if is_direct_expr_ref:
                    expr_def = f"Direct expression reference from '{sink.node_name}' to '{source.node_name}'"

                chain = TaintChain(
                    source=source,
                    sink=sink,
                    taint_type=source.taint_type,
                    path=path,
                    trace_steps=trace_steps,
                    is_sanitized=is_sanitized,
                    sanitizers=sanitizers_found,
                    expression_dereference=expr_def,
                )
                chains.append(chain)
                seen_chains.add(chain_key)

        return chains

    def generate_findings(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        """Run taint analysis and return FlowLint findings for all unsanitized taint flows."""
        chains = self.analyze(workflow, graph)
        findings: List[Finding] = []

        for chain in chains:
            if not chain.is_sanitized:
                findings.append(chain.to_finding())

        return findings
