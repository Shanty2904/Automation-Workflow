"""Base abstraction for baseline linters and comparative tools."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Union

from flowlint.models import Finding
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.parser.parser import load_and_build_graph


class BaseBaselineAdapter(ABC):
    """Abstract interface for external or baseline comparative analyzers."""

    name: str = "BaseBaseline"
    description: str = "Base baseline analyzer interface"

    @abstractmethod
    def analyze(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        """Execute baseline analysis over parsed workflow and graph."""
        pass

    def analyze_file(self, file_path: Union[str, Path]) -> List[Finding]:
        """Load workflow and execute baseline analysis."""
        workflow, graph = load_and_build_graph(file_path)
        return self.analyze(workflow, graph)
