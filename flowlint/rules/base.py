"""Base Rule interface for FlowLint static analysis rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow


class BaseRule(ABC):
    """Abstract base class for all FlowLint static defect detection rules."""

    id: str
    name: str
    severity: Severity
    description: str

    @abstractmethod
    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        """Execute rule analysis over workflow model and graph.
        
        Args:
            workflow: The defensive Pydantic workflow model.
            graph: The NetworkX workflow execution multigraph.
            
        Returns:
            List of Finding instances representing detected defects.
        """
        pass
