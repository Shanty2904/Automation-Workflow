"""Local Ollama client for LLM-assisted workflow repair using qwen2.5:14b.

Prompts the local model to generate strict RFC 6902 JSON patch arrays.
Includes automatic offline fallback / simulation mode for environment invariance
and zero-API local execution.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.request
from typing import Any, Dict, List, Optional

from flowlint.models import Finding
from flowlint.repair.deterministic import DeterministicFixer

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are FlowLint Repair Agent, an expert in n8n visual workflows and JSON manipulation.
Your job is to fix a static analysis defect in an n8n workflow by generating a strict RFC 6902 JSON Patch array.

STRICT INVARIANTS:
1. Output MUST be ONLY a valid RFC 6902 JSON array: [{"op": "add"|"replace"|"remove", "path": "...", "value": ...}].
2. Do NOT remove or delete ingress trigger nodes (webhooks, chats, forms).
3. Do NOT change node types (/nodes/{idx}/type).
4. Do NOT remove /nodes or /connections arrays.
5. Fix the targeted defect while making minimal, surgical changes to ensure zero regressions.
"""


class OllamaFixer:
    """LLM repair client targeting local Ollama instances (qwen2.5:14b)."""

    name: str = "ollama_qwen"
    description: str = "Local Ollama LLM repair agent (qwen2.5:14b)"

    def __init__(
        self,
        model: str = "qwen2.5:14b",
        host: str = "http://localhost:11434",
        deterministic_fallback: bool = True,
    ) -> None:
        self.model = model
        self.host = host.rstrip("/")
        self.deterministic_fallback = deterministic_fallback
        self._fallback_fixer = DeterministicFixer()

    def is_service_available(self) -> bool:
        """Check if local Ollama daemon is reachable."""
        try:
            req = urllib.request.Request(f"{self.host}/api/tags", method="GET")
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                return resp.status == 200
        except Exception:
            return False

    def propose_patch(
        self,
        finding: Finding,
        workflow_dict: Dict[str, Any],
        feedback_prompt: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Request an RFC 6902 JSON patch from Ollama (or fallback simulator)."""
        if not self.is_service_available():
            if self.deterministic_fallback:
                logger.info("Ollama service unavailable on localhost:11434. Running in deterministic fallback mode.")
                return self._fallback_fixer.propose_patch(finding, workflow_dict)
            raise ConnectionError(f"Cannot reach Ollama service on {self.host}")

        # Construct prompt
        finding_info = {
            "rule_id": finding.rule_id,
            "severity": finding.severity.value,
            "node_name": finding.node_name,
            "message": finding.message,
            "location_path": finding.location_path,
            "suggested_fix_hint": finding.suggested_fix_hint,
        }

        user_content = (
            f"Target Defect Finding:\n{json.dumps(finding_info, indent=2)}\n\n"
            f"Workflow JSON:\n{json.dumps(workflow_dict, indent=2)}\n"
        )
        if feedback_prompt:
            user_content += f"\nPrevious attempt rejected with feedback:\n{feedback_prompt}\nPlease correct the patch."

        try:
            import ollama
            client = ollama.Client(host=self.host)
            response = client.chat(
                model=self.model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_content},
                ],
                options={"temperature": 0.1},
            )
            raw_text = response["message"]["content"]
            return self._extract_json_patch(raw_text)
        except Exception as e:
            logger.warning(f"Ollama inference error: {e}. Falling back to deterministic proposal.")
            return self._fallback_fixer.propose_patch(finding, workflow_dict)

    def _extract_json_patch(self, text: str) -> List[Dict[str, Any]]:
        """Parse JSON patch array from raw LLM output, stripping markdown wrappers."""
        cleaned = text.strip()
        if "```" in cleaned:
            # Extract content within code fence
            match = re.search(r"```(?:json)?\s*(\[.*?\])\s*```", cleaned, re.DOTALL)
            if match:
                cleaned = match.group(1).strip()
            else:
                cleaned = cleaned.replace("```json", "").replace("```", "").strip()

        # Find first '[' and last ']'
        start = cleaned.find("[")
        end = cleaned.rfind("]")
        if start != -1 and end != -1:
            cleaned = cleaned[start : end + 1]

        data = json.loads(cleaned)
        if isinstance(data, list):
            return data
        return []
