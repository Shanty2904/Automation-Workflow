"""Rule Engine registry and orchestrator for FlowLint."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Union

from flowlint.models import Finding
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.parser.parser import load_and_build_graph, parse_workflow_file
from flowlint.rules.base import BaseRule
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


def get_default_rules() -> List[BaseRule]:
    """Instantiate and return the canonical set of D01-D12 static rules."""
    return [
        D01NoErrorHandling(),
        D02HardcodedSecrets(),
        D03MutatingHttp(),
        D04UnguardedWebhook(),
        D05OrphanNodes(),
        D06UncontrolledCycles(),
        D07UnguardedLlmAction(),
        D08SensitiveDataFlow(),
        D09RiskyCode(),
        D10UnknownNodeTypes(),
        D11DisabledNodesOnPath(),
        D12BrokenExpressionReferences(),
    ]


class RuleEngine:
    """Executes configured static analysis rules over n8n workflows."""

    def __init__(self, rules: Optional[List[BaseRule]] = None) -> None:
        self.rules: List[BaseRule] = rules if rules is not None else get_default_rules()
        self._rules_by_id: Dict[str, BaseRule] = {r.id: r for r in self.rules}

    def get_rule(self, rule_id: str) -> Optional[BaseRule]:
        return self._rules_by_id.get(rule_id.upper())

    def run(
        self,
        workflow: Workflow,
        graph: Optional[WorkflowGraph] = None,
        include_dataflow: bool = False,
    ) -> List[Finding]:
        """Execute all configured rules over a Workflow instance, optionally running dataflow taint analysis."""
        if graph is None:
            graph = WorkflowGraph(workflow)

        findings: List[Finding] = []
        for rule in self.rules:
            rule_findings = rule.check(workflow, graph)
            findings.extend(rule_findings)

        if include_dataflow:
            from flowlint.dataflow.engine import DataFlowEngine
            df_engine = DataFlowEngine()
            df_findings = df_engine.generate_findings(workflow, graph)
            # Merge findings avoiding duplicate rule-node findings
            existing_keys = {(f.rule_id, f.node_name) for f in findings}
            for df_f in df_findings:
                if (df_f.rule_id, df_f.node_name) not in existing_keys:
                    findings.append(df_f)

        return findings

    def run_on_file(
        self,
        file_path: Union[str, Path],
        include_dataflow: bool = False,
    ) -> List[Finding]:
        """Load workflow file from disk and execute analysis."""
        workflow, graph = load_and_build_graph(file_path)
        return self.run(workflow, graph, include_dataflow=include_dataflow)
