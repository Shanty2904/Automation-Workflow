"""FlowLint Automated Repair Loop & Baseline Fixer Package.

Provides RFC 6902 JSON patch generation, safety allowlist enforcement,
local Ollama LLM integration (qwen2.5:14b), deterministic baseline fixing,
and iterative regression verification.
"""

from flowlint.repair.allowlist import validate_patch_against_allowlist
from flowlint.repair.audit import log_repair_audit
from flowlint.repair.deterministic import DeterministicFixer
from flowlint.repair.loop import RepairLoop
from flowlint.repair.models import (
    PatchOperation,
    RepairAttempt,
    RepairAuditEntry,
    RepairVerificationResult,
    WorkflowRepairResult,
)
from flowlint.repair.ollama_client import OllamaFixer

__all__ = [
    "RepairLoop",
    "DeterministicFixer",
    "OllamaFixer",
    "validate_patch_against_allowlist",
    "log_repair_audit",
    "PatchOperation",
    "RepairAttempt",
    "RepairVerificationResult",
    "WorkflowRepairResult",
    "RepairAuditEntry",
]
