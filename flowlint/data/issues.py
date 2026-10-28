"""Manual real-world defect import for community posts and issue trackers.

Human-in-the-loop ingestion path adding workflows under the 'forum_reported'
provenance class with complete metadata auditing and manifest updates.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, Optional, Union

from flowlint.data.dedup import compute_canonical_hash, compute_structural_fingerprint
from flowlint.data.manifest import ManifestRecord, append_manifest_record, load_manifest, save_manifest
from flowlint.data.sources import ProvenanceClass
from flowlint.parser.parser import validate_workflow_structure


def import_issue_workflow(
    raw_content: Union[str, Dict[str, Any]],
    source_url: str,
    description: str,
    defect_class: str,
    node_name: Optional[str] = None,
    reported_date: Optional[str] = None,
    issues_dir: Path = Path("data/issues"),
    clean_dir: Path = Path("data/clean"),
    manifest_path: Path = Path("data/manifest.jsonl"),
) -> ManifestRecord:
    """Import a real-world defect report into the dataset with 'forum_reported' provenance."""
    if isinstance(raw_content, str):
        data = json.loads(raw_content)
    else:
        data = raw_content

    is_valid, reason = validate_workflow_structure(data)
    if not is_valid:
        raise ValueError(f"Imported workflow JSON is invalid: {reason}")

    c_hash = compute_canonical_hash(data)
    s_fingerprint = compute_structural_fingerprint(data)

    issues_dir.mkdir(parents=True, exist_ok=True)
    clean_dir.mkdir(parents=True, exist_ok=True)

    # 1. Save copy to data/issues/
    issue_file = issues_dir / f"{c_hash}.json"
    issue_file.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    # 2. Save metadata sidecar
    meta_file = issues_dir / f"{c_hash}.meta.json"
    meta_data = {
        "workflow_hash": c_hash,
        "source_url": source_url,
        "description": description,
        "defect_class": defect_class,
        "node_name": node_name or "unknown",
        "reported_date": reported_date or datetime.now(timezone.utc).isoformat(),
        "imported_at": datetime.now(timezone.utc).isoformat(),
        "provenance_class": ProvenanceClass.FORUM_REPORTED.value,
    }
    meta_file.write_text(json.dumps(meta_data, indent=2), encoding="utf-8")

    # 3. Save copy to data/clean/
    clean_file = clean_dir / f"{c_hash}.json"
    clean_file.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    # 4. Compute structural metrics
    nodes = data.get("nodes", [])
    types_set = {n.get("type", "") for n in nodes if isinstance(n, dict)}
    has_ai = any("@n8n/n8n-nodes-langchain" in t or "langchain" in t.lower() for t in types_set)
    has_code = any("code" in t.lower() or "function" in t.lower() for t in types_set)
    has_webhook = any("webhook" in t.lower() for t in types_set)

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
        source_name="forum_reported_issue",
        repo_url=source_url,
        commit_hash="manual_import",
        provenance_class=ProvenanceClass.FORUM_REPORTED.value,
        original_filename=f"{c_hash}.json",
        license_note="Fair use / research community report",
        node_count=len(nodes),
        edge_count=edge_count,
        distinct_node_types=len(types_set),
        has_ai_nodes=has_ai,
        has_code_node=has_code,
        has_webhook_trigger=has_webhook,
        structural_fingerprint=s_fingerprint,
        duplicates_found_in=[],
    )

    # 5. Update manifest.jsonl
    existing_manifest = load_manifest(manifest_path)
    # Check if hash already exists
    updated = False
    for i, existing in enumerate(existing_manifest):
        if existing.workflow_hash == c_hash:
            existing_manifest[i] = rec
            updated = True
            break
    if not updated:
        existing_manifest.append(rec)
    save_manifest(manifest_path, existing_manifest)

    return rec
