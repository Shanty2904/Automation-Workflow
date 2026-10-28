"""Annotation data models and taxonomy loaders for ground-truth labeling."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
import yaml


class TaxonomyEntry(BaseModel):
    """Specification of an individual defect class in the taxonomy."""
    id: str = Field(..., description="Unique defect class ID (e.g., 'D01')")
    name: str = Field(..., description="Short descriptive name")
    description: str = Field(..., description="Detailed academic definition")
    severity: str = Field(..., description="Default severity classification")


class TaxonomyConfig(BaseModel):
    """Root container for versioned defect taxonomy."""
    version: str = Field(..., description="Taxonomy semantic version, e.g. '1.0.0'")
    title: str
    description: str
    defects: List[TaxonomyEntry]

    @property
    def defects_map(self) -> Dict[str, TaxonomyEntry]:
        return {d.id: d for d in self.defects}


def load_taxonomy(taxonomy_path: Optional[Path | str] = None) -> TaxonomyConfig:
    """Load and validate the versioned taxonomy YAML."""
    path = Path(taxonomy_path) if taxonomy_path else Path("configs/taxonomy.yaml")
    if not path.is_file():
        raise FileNotFoundError(f"Taxonomy configuration file not found at: {path}")

    raw_data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return TaxonomyConfig.model_validate(raw_data)


class DefectAnnotation(BaseModel):
    """A single defect recorded on a specific node."""
    defect_class: str = Field(..., description="Defect ID from taxonomy or 'OTHER'")
    node_name: str = Field(..., description="Target node display name")
    note: str = Field(default="", description="Annotator rationale or evidence note")


class WorkflowAnnotation(BaseModel):
    """Complete ground-truth annotation for a single workflow by an annotator."""
    annotator_id: str = Field(..., description="Unique identifier of the annotator")
    workflow_hash: str = Field(..., description="Canonical SHA-256 hash of the workflow")
    taxonomy_version: str = Field(..., description="Taxonomy version active during annotation")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 annotation creation timestamp",
    )
    started_at: Optional[str] = Field(
        default=None, description="ISO 8601 timestamp when workflow review started"
    )
    completed_at: Optional[str] = Field(
        default=None, description="ISO 8601 timestamp when workflow review completed"
    )
    duration_seconds: Optional[float] = Field(
        default=None, description="Total active duration in seconds spent annotating workflow"
    )
    annotations: List[DefectAnnotation] = Field(
        default_factory=list, description="List of identified defects"
    )
    is_defect_free: bool = Field(
        default=False, description="Explicitly confirmed to contain zero defects"
    )
    general_notes: Optional[str] = Field(default=None, description="Optional overall review comment")

    def save_to_file(self, base_dir: Path = Path("data/labeled")) -> Path:
        """Persist annotation into data/labeled/<annotator_id>/<workflow_hash>.json."""
        target_dir = base_dir / self.annotator_id
        target_dir.mkdir(parents=True, exist_ok=True)
        file_path = target_dir / f"{self.workflow_hash}.json"
        file_path.write_text(
            json.dumps(self.model_dump(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return file_path


class TaxonomyCandidate(BaseModel):
    """An open-coding candidate logged when an annotator observes an unclassified defect."""
    workflow_hash: str
    annotator_id: str
    node_name: str
    free_text_note: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def append_to_log(self, candidates_path: Path = Path("data/labeled/taxonomy_candidates.jsonl")) -> None:
        """Append candidate observation to JSONL log."""
        candidates_path.parent.mkdir(parents=True, exist_ok=True)
        with candidates_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(self.model_dump(), ensure_ascii=False) + "\n")
