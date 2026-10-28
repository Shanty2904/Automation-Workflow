"""Baseline Adapter: Manual / External Finding Importer.

Imports findings from external audits, CSV exports, or JSON finding files
to facilitate comparative evaluation against manual expert reviews.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List, Union

from flowlint.eval.baselines.base import BaseBaselineAdapter
from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow


class ManualImportAdapter(BaseBaselineAdapter):
    """Adapter reading externally formatted manual audit findings."""

    name: str = "manual_import"
    description: str = "Adapter importing external manual audit records (CSV / JSON)"

    def __init__(self, external_file: Union[str, Path]) -> None:
        self.external_file = Path(external_file)
        self.external_findings_by_workflow: Dict[str, List[Finding]] = {}
        self._load_external_file()

    def _load_external_file(self) -> None:
        if not self.external_file.exists():
            return

        suffix = self.external_file.suffix.lower()
        if suffix == ".json":
            data = json.loads(self.external_file.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    wf_name = item.get("workflow_name") or item.get("workflow_file") or item.get("workflow_hash") or "default"
                    finding = Finding(
                        rule_id=item.get("rule_id", "D01"),
                        severity=Severity(item.get("severity", "MEDIUM")),
                        node_name=item.get("node_name", "Unknown Node"),
                        node_id=item.get("node_id"),
                        message=item.get("message", "Imported manual defect"),
                        evidence=item.get("evidence", {}),
                        location_path=item.get("location_path", "/nodes/0"),
                        suggested_fix_hint=item.get("suggested_fix_hint", "Review manual finding"),
                    )
                    self.external_findings_by_workflow.setdefault(wf_name, []).append(finding)

        elif suffix == ".csv":
            with open(self.external_file, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    wf_name = row.get("workflow_name") or row.get("workflow_file") or row.get("workflow_hash") or "default"
                    finding = Finding(
                        rule_id=row.get("rule_id", "D01"),
                        severity=Severity(row.get("severity", "MEDIUM")),
                        node_name=row.get("node_name", "Unknown Node"),
                        node_id=row.get("node_id"),
                        message=row.get("message", "Imported manual defect"),
                        evidence={"source": "csv_import", "raw_row": row},
                        location_path=row.get("location_path", "/nodes/0"),
                        suggested_fix_hint=row.get("suggested_fix_hint", "Review manual finding"),
                    )
                    self.external_findings_by_workflow.setdefault(wf_name, []).append(finding)

    def analyze(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        # Match by workflow name, or fallback to default
        if workflow.name in self.external_findings_by_workflow:
            return self.external_findings_by_workflow[workflow.name]
        return self.external_findings_by_workflow.get("default", [])
