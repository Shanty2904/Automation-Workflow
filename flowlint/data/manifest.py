"""Manifest schema and audit trail management for clean workflows.

Each record in data/manifest.jsonl establishes academic provenance,
tracking the exact origin commit, license, structural metrics, and duplicate occurrences.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DuplicateRecord(BaseModel):
    """Provenance record of an identical workflow found in another source."""
    source_name: str
    original_path: str
    commit_hash: str


class ManifestRecord(BaseModel):
    """Detailed audit record for a validated, deduplicated workflow."""
    workflow_hash: str = Field(..., description="Canonical SHA-256 hash")
    clean_path: str = Field(..., description="Relative path in data/clean/<hash>.json")
    source_name: str = Field(..., description="Primary source repo or origin")
    repo_url: Optional[str] = Field(None, description="Repository URL")
    commit_hash: str = Field(..., description="Source commit SHA")
    provenance_class: str = Field(..., description="template_curated | personal_repo | generated_or_unverified | forum_reported")
    original_filename: str = Field(..., description="Original filename in raw clone")
    license_note: str = Field(default="unspecified", description="License summary")
    node_count: int = Field(..., description="Total node count")
    edge_count: int = Field(..., description="Total connection edge count")
    distinct_node_types: int = Field(..., description="Number of distinct node types")
    has_ai_nodes: bool = Field(default=False, description="Contains LangChain AI nodes")
    has_code_node: bool = Field(default=False, description="Contains Code or Function nodes")
    has_webhook_trigger: bool = Field(default=False, description="Triggered by Webhook")
    structural_fingerprint: str = Field(..., description="Multiset type + edge count fingerprint")
    duplicates_found_in: List[DuplicateRecord] = Field(
        default_factory=list, description="Other repositories containing exact duplicates"
    )

    def to_jsonl(self) -> str:
        """Serialize record to a single JSON line."""
        return json.dumps(self.model_dump(), ensure_ascii=False)


def append_manifest_record(manifest_path: Path, record: ManifestRecord) -> None:
    """Append a single record to data/manifest.jsonl."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("a", encoding="utf-8") as f:
        f.write(record.to_jsonl() + "\n")


def load_manifest(manifest_path: Path = Path("data/manifest.jsonl")) -> List[ManifestRecord]:
    """Read all records from data/manifest.jsonl."""
    if not manifest_path.is_file():
        return []
    records: List[ManifestRecord] = []
    with manifest_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(ManifestRecord.model_validate(json.loads(line)))
    return records


def save_manifest(manifest_path: Path, records: List[ManifestRecord]) -> None:
    """Overwrite data/manifest.jsonl with a list of records."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(r.to_jsonl() + "\n")
