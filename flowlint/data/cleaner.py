"""Dataset cleaning, schema validation, and deduplication pipeline.

Validates all JSON files in data/raw/, records rejections to data/rejects.jsonl,
deduplicates via canonical hash into data/clean/, and generates data/manifest.jsonl.
"""

from __future__ import annotations

from collections import Counter
import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from flowlint.data.collector import extract_license_note, get_git_commit_hash
from flowlint.data.dedup import (
    compute_canonical_hash,
    compute_structural_fingerprint,
    sanitize_for_canonical_hash,
)
from flowlint.data.manifest import (
    DuplicateRecord,
    ManifestRecord,
    save_manifest,
)
from flowlint.data.sources import ProvenanceClass, load_sources_config
from flowlint.parser.parser import validate_workflow_structure

logger = logging.getLogger(__name__)


def log_rejection(rejects_path: Path, record: Dict[str, Any]) -> None:
    """Log a rejected non-workflow file to data/rejects.jsonl."""
    rejects_path.parent.mkdir(parents=True, exist_ok=True)
    with rejects_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def determine_provenance_for_file(
    source_name: str,
    base_provenance: ProvenanceClass,
    rel_path: Path,
) -> str:
    """Determine provenance class with special handling for hybrid repositories."""
    # oxbshw/Open-Workflow-Library hybrid rule:
    # "template_curated for source files; generated_or_unverified for any generated templates"
    if "open-workflow-library" in source_name.lower():
        parts_lower = [p.lower() for p in rel_path.parts]
        if "generated" in parts_lower or any("gen" in p for p in parts_lower):
            return ProvenanceClass.GENERATED_OR_UNVERIFIED.value
        return ProvenanceClass.TEMPLATE_CURATED.value

    return base_provenance.value


def clean_raw_dataset(
    raw_dir: Path = Path("data/raw"),
    clean_dir: Path = Path("data/clean"),
    rejects_path: Path = Path("data/rejects.jsonl"),
    manifest_path: Path = Path("data/manifest.jsonl"),
    config_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Execute cleaning, validation, and deduplication over raw JSON files."""
    sources_cfg = load_sources_config(config_path)
    sources_by_name = {s.name: s for s in sources_cfg.sources}

    clean_dir.mkdir(parents=True, exist_ok=True)
    # Clear previous rejects log
    if rejects_path.exists():
        rejects_path.unlink()

    # Track sources metadata (commit hash, license)
    source_metadata: Dict[str, Dict[str, str]] = {}
    for s_name, s_decl in sources_by_name.items():
        s_path = raw_dir / s_name
        commit = get_git_commit_hash(s_path) if s_path.exists() else "unknown"
        license_note = extract_license_note(s_path) if s_path.exists() else "unspecified"
        source_metadata[s_name] = {
            "commit_hash": commit,
            "license_note": license_note,
            "repo_url": s_decl.url or "",
            "provenance_class": s_decl.provenance_class.value,
        }

    total_examined = 0
    valid_count = 0
    rejected_count = 0
    rejection_reasons = Counter()

    manifest_records: Dict[str, ManifestRecord] = {}

    # Traverse all json files under raw_dir
    json_files = sorted(list(raw_dir.rglob("*.json")))

    for fpath in json_files:
        total_examined += 1

        # Identify which source repository this file belongs to
        rel_to_raw = fpath.relative_to(raw_dir)
        source_name = rel_to_raw.parts[0] if rel_to_raw.parts else "unknown"

        s_meta = source_metadata.get(source_name, {
            "commit_hash": "unknown",
            "license_note": "unspecified",
            "repo_url": "",
            "provenance_class": "template_curated",
        })

        # Read JSON
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
            if not content.strip():
                raise ValueError("empty_file")
            data = json.loads(content)
        except Exception as e:
            reason = "empty_file" if "empty" in str(e) else "invalid_json"
            rejected_count += 1
            rejection_reasons[reason] += 1
            log_rejection(rejects_path, {
                "source_name": source_name,
                "file_path": str(fpath),
                "reason_code": reason,
                "error": str(e),
            })
            continue

        # Structural check
        is_valid, reason = validate_workflow_structure(data)
        if not is_valid:
            rejected_count += 1
            rejection_reasons[reason or "not_workflow"] += 1
            log_rejection(rejects_path, {
                "source_name": source_name,
                "file_path": str(fpath),
                "reason_code": reason or "not_workflow",
            })
            continue

        # Valid workflow
        valid_count += 1

        # Canonical hash & deduplication
        c_hash = compute_canonical_hash(data)
        s_fingerprint = compute_structural_fingerprint(data)

        source_decl = sources_by_name.get(source_name)
        base_prov = source_decl.provenance_class if source_decl else ProvenanceClass.TEMPLATE_CURATED
        prov_class = determine_provenance_for_file(source_name, base_prov, rel_to_raw)

        if c_hash in manifest_records:
            # Duplicate found
            manifest_records[c_hash].duplicates_found_in.append(
                DuplicateRecord(
                    source_name=source_name,
                    original_path=str(rel_to_raw),
                    commit_hash=s_meta["commit_hash"],
                )
            )
        else:
            # First representative of this canonical hash: save clean copy
            clean_file = clean_dir / f"{c_hash}.json"
            clean_file.write_text(
                json.dumps(data, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

            # Compute features for manifest audit
            nodes = data.get("nodes", [])
            types_set = {n.get("type", "") for n in nodes if isinstance(n, dict)}
            has_ai = any("@n8n/n8n-nodes-langchain" in t or "langchain" in t.lower() for t in types_set)
            has_code = any("code" in t.lower() or "function" in t.lower() for t in types_set)
            has_webhook = any("webhook" in t.lower() for t in types_set)

            # Count edges
            edge_count = 0
            conns = data.get("connections", {})
            if isinstance(conns, dict):
                for _, c_types in conns.items():
                    if isinstance(c_types, dict):
                        for _, slots in c_types.items():
                            if isinstance(slots, list):
                                for slot in slots:
                                    if isinstance(slot, list):
                                        edge_count += len(slot)

            rec = ManifestRecord(
                workflow_hash=c_hash,
                clean_path=f"data/clean/{c_hash}.json",
                source_name=source_name,
                repo_url=s_meta["repo_url"],
                commit_hash=s_meta["commit_hash"],
                provenance_class=prov_class,
                original_filename=fpath.name,
                license_note=s_meta["license_note"],
                node_count=len(nodes),
                edge_count=edge_count,
                distinct_node_types=len(types_set),
                has_ai_nodes=has_ai,
                has_code_node=has_code,
                has_webhook_trigger=has_webhook,
                structural_fingerprint=s_fingerprint,
                duplicates_found_in=[],
            )
            manifest_records[c_hash] = rec

    # Save manifest.jsonl
    save_manifest(manifest_path, list(manifest_records.values()))

    return {
        "total_examined": total_examined,
        "valid_count": valid_count,
        "rejected_count": rejected_count,
        "unique_clean_count": len(manifest_records),
        "duplicate_count": valid_count - len(manifest_records),
        "rejection_reasons": dict(rejection_reasons),
    }
