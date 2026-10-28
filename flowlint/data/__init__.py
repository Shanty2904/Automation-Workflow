"""FlowLint data pipeline package."""

from flowlint.data.cleaner import clean_raw_dataset, determine_provenance_for_file
from flowlint.data.collector import collect_all_sources, collect_source
from flowlint.data.dedup import (
    compute_canonical_hash,
    compute_structural_fingerprint,
    sanitize_for_canonical_hash,
)
from flowlint.data.manifest import (
    DuplicateRecord,
    ManifestRecord,
    load_manifest,
    save_manifest,
)
from flowlint.data.sources import (
    ProvenanceClass,
    SourceDeclaration,
    SourcesConfig,
    load_sources_config,
)
from flowlint.data.splitter import (
    FrozenTestSetError,
    create_dataset_splits,
    get_node_count_bucket,
)
from flowlint.data.stats import (
    compute_dataset_statistics,
    generate_stats_report,
    generate_threats_to_validity,
)

__all__ = [
    "ProvenanceClass",
    "SourceDeclaration",
    "SourcesConfig",
    "load_sources_config",
    "collect_source",
    "collect_all_sources",
    "clean_raw_dataset",
    "determine_provenance_for_file",
    "compute_canonical_hash",
    "compute_structural_fingerprint",
    "sanitize_for_canonical_hash",
    "DuplicateRecord",
    "ManifestRecord",
    "load_manifest",
    "save_manifest",
    "compute_dataset_statistics",
    "generate_stats_report",
    "generate_threats_to_validity",
    "FrozenTestSetError",
    "create_dataset_splits",
    "get_node_count_bucket",
]
