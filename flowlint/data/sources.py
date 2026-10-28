"""Declared data sources and provenance classification schema."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import List, Literal, Optional

from pydantic import BaseModel, Field
import yaml


class ProvenanceClass(str, Enum):
    """Rigorous classification of workflow provenance for academic validity."""
    TEMPLATE_CURATED = "template_curated"
    PERSONAL_REPO = "personal_repo"
    GENERATED_OR_UNVERIFIED = "generated_or_unverified"
    FORUM_REPORTED = "forum_reported"


class SourceDeclaration(BaseModel):
    """Specification of a declared dataset origin."""
    name: str = Field(..., description="Unique source identifier")
    type: Literal["git_repo", "local_folder", "hf_dataset_file", "manual_import"]
    url: Optional[str] = Field(None, description="Repository or download URL")
    provenance_class: ProvenanceClass = Field(..., description="Declared provenance class")
    description: Optional[str] = Field(None, description="Academic notes on source nature")


class SourcesConfig(BaseModel):
    """Root configuration for all declared data sources."""
    sources: List[SourceDeclaration]


def load_sources_config(config_path: Optional[Path | str] = None) -> SourcesConfig:
    """Load and validate the declared dataset sources configuration."""
    if config_path is None:
        config_path = Path("configs/sources.yaml")
    else:
        config_path = Path(config_path)

    if not config_path.is_file():
        raise FileNotFoundError(f"Sources configuration file not found at: {config_path}")

    raw_yaml = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    return SourcesConfig.model_validate(raw_yaml)
