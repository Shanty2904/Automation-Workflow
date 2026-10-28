"""Data collection engine for declared git repositories.

Executes shallow cloning (--depth 1), captures exact commit hashes and clone timestamps,
and extracts repository licensing metadata for academic provenance.
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from pathlib import Path
import shutil
import subprocess
from typing import Any, Dict, List, Optional

from flowlint.data.sources import ProvenanceClass, SourceDeclaration, load_sources_config

logger = logging.getLogger(__name__)


def get_git_commit_hash(repo_dir: Path) -> str:
    """Retrieve the exact commit SHA of a git repository."""
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout.strip()
    except Exception as e:
        logger.warning(f"Failed to get commit hash for {repo_dir}: {e}")
        return "unknown"


def extract_license_note(repo_dir: Path) -> str:
    """Inspect repository root for standard LICENSE files and summarize."""
    for pattern in ("LICENSE*", "COPYING*", "LICENCE*"):
        matches = list(repo_dir.glob(pattern))
        for match in matches:
            if match.is_file():
                try:
                    text = match.read_text(encoding="utf-8", errors="ignore").strip()
                    first_line = text.split("\n")[0].strip() if text else "Empty license"
                    return f"{match.name}: {first_line[:80]}"
                except Exception:
                    return match.name
    return "unspecified"


def collect_source(
    source: SourceDeclaration,
    raw_dir: Path,
    refresh: bool = False,
) -> Dict[str, Any]:
    """Collect a single declared data source."""
    target_path = raw_dir / source.name
    target_path.parent.mkdir(parents=True, exist_ok=True)

    if source.type != "git_repo":
        return {
            "source_name": source.name,
            "type": source.type,
            "status": "skipped_unsupported_type",
            "path": str(target_path),
        }

    if not source.url:
        return {
            "source_name": source.name,
            "status": "error_no_url",
            "path": str(target_path),
        }

    already_exists = target_path.exists() and (target_path / ".git").exists()

    if already_exists and not refresh:
        commit_hash = get_git_commit_hash(target_path)
        license_note = extract_license_note(target_path)
        return {
            "source_name": source.name,
            "status": "already_cloned",
            "commit_hash": commit_hash,
            "path": str(target_path),
            "license_note": license_note,
            "provenance_class": source.provenance_class.value,
            "url": source.url,
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }

    if already_exists and refresh:
        shutil.rmtree(target_path, ignore_errors=True)

    logger.info(f"Cloning {source.url} into {target_path} (shallow --depth 1)...")
    res = subprocess.run(
        ["git", "clone", "--depth", "1", source.url, str(target_path)],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        logger.error(f"Failed to clone {source.url}: {res.stderr}")
        return {
            "source_name": source.name,
            "status": "clone_failed",
            "error": res.stderr.strip(),
            "path": str(target_path),
        }

    commit_hash = get_git_commit_hash(target_path)
    license_note = extract_license_note(target_path)

    return {
        "source_name": source.name,
        "status": "cloned",
        "commit_hash": commit_hash,
        "path": str(target_path),
        "license_note": license_note,
        "provenance_class": source.provenance_class.value,
        "url": source.url,
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }


def collect_all_sources(
    config_path: Optional[Path | str] = None,
    raw_dir: Path = Path("data/raw"),
    refresh: bool = False,
) -> List[Dict[str, Any]]:
    """Execute shallow collection of all configured data sources."""
    cfg = load_sources_config(config_path)
    raw_dir.mkdir(parents=True, exist_ok=True)

    results: List[Dict[str, Any]] = []
    for src in cfg.sources:
        logger.info(f"Processing source '{src.name}' ({src.provenance_class.value})...")
        res = collect_source(src, raw_dir, refresh=refresh)
        results.append(res)
    return results
