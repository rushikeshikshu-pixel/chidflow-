from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional, Tuple

from chidflow.models import ToolCallRequest, ToolCallVerdict
from chidflow.policy import PolicyEngine
from chidflow.vault import CredentialVault

logger = logging.getLogger("chidflow.bridges.openshell")


class OpenShellSupervisorBridge:
    """
    In-repo adapter that runs PolicyEngine on a supervisor-shaped tool request.

    The class name is historical. This method does not connect to NVIDIA OpenShell,
    a DPU, or Landlock. It calls the local policy engine and returns that verdict.
    """

    def __init__(
        self,
        policy_engine: PolicyEngine,
        vault: Optional[CredentialVault] = None,
        enforce_strict_isolation: bool = True,
    ):
        self.policy_engine = policy_engine
        self.vault = vault or CredentialVault()
        self.enforce_strict_isolation = enforce_strict_isolation

    def intercept_openshell_request(
        self,
        sandbox_id: str,
        http_method: str,
        destination_url: str,
        payload: Dict[str, Any],
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Apply the local policy engine to one tool payload.

        Args:
            sandbox_id: Caller label stored as the graph node id.
            http_method: Unused by the policy check.
            destination_url: Fallback tool name when the payload has none.
            payload: Parsed JSON payload or MCP tool call.

        Returns:
            (allowed: bool, modified_payload_or_error: Dict)
        """
        # Determine tool name or intent
        tool_name = payload.get("tool") or payload.get("name") or destination_url
        raw_args = payload.get("arguments") or payload.get("params") or {}

        # Tool call shaped like a supervisor envelope. Evaluated locally.
        request = ToolCallRequest(
            rpc_id=payload.get("id", sandbox_id),
            tool_name=tool_name,
            arguments=raw_args,
            caller_node=f"sandbox_{sandbox_id}",
        )

        # Evaluate real-time Min-Cut
        verdict: ToolCallVerdict = self.policy_engine.evaluate(request)

        if not verdict.allowed:
            logger.warning(
                f"[POLICY DENIED] caller {sandbox_id} tool {tool_name}: {verdict.violation_reason}"
            )
            return False, {
                "error": "CHIDFLOW_MIN_CUT_POLICY_VIOLATION",
                "status_code": 403,
                "detail": verdict.violation_reason,
                "choke_points": verdict.choke_points,
            }

        # Dynamic credential substitution
        cleared_payload = self.vault.inject_credentials(payload)

        # Attach cryptographic audit receipt into headers or payload
        if verdict.receipt:
            cleared_payload["_chidflow_receipt"] = verdict.receipt.to_dict()

        return True, cleared_payload
