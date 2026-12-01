"""Runnable invoice-to-payment demo.

An approver binds ``pay_invoice`` to one invoice, one payee, and ₹50,000.
The agent is blocked if it changes the amount or the payee, because the
approval HMAC covers the SHA-256 of the canonical arguments. The matching
call is paid once. A second use is rejected.

Run:
    python -m chidflow.invoice_demo
    chid invoice-demo
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Optional

from chidflow.bound_approval import ApprovalDecision, BoundApprovalStore
from chidflow.graph import DynamicFlowGraph
from chidflow.models import SecurityClassification, ToolCallRequest
from chidflow.policy import PolicyEngine
from chidflow.proof import ClearinghouseSigner
from chidflow.signing import demo_signing_secret

TOOL_NAME = "pay_invoice"

APPROVED_ARGS: Dict[str, Any] = {
    "invoice_id": "INV-2026-0142",
    "payee": "Mehta Textiles Pvt Ltd",
    "amount_inr": 50000,
    "currency": "INR",
}


def attempt_payment(
    store: BoundApprovalStore,
    policy: PolicyEngine,
    approval_id: str,
    arguments: Dict[str, Any],
    *,
    now: Optional[float] = None,
) -> ApprovalDecision:
    """Pay only when the approval matches and the min-cut policy allows the call.

    A mismatch, expiry, or replay returns before ``PolicyEngine.evaluate``, so
    the approval is not consumed and the graph is not mutated. A policy denial
    also leaves the approval unused. The ledger consume runs only after both
    checks pass, and it is atomic in SQLite.
    """
    preview = store.classify(approval_id, TOOL_NAME, arguments, now=now)
    if preview.reason != "ready":
        return preview
    verdict = policy.evaluate(
        ToolCallRequest(
            rpc_id=approval_id,
            tool_name=TOOL_NAME,
            arguments=arguments,
            caller_node="agent_memory",
        )
    )
    if not verdict.allowed:
        return ApprovalDecision(
            False,
            "policy_denied",
            approval_id,
            preview.args_hash,
            TOOL_NAME,
        )
    decision = store.execute(approval_id, TOOL_NAME, arguments, now=now)
    if decision.allowed and verdict.receipt is not None:
        decision.receipt_id = verdict.receipt.receipt_id
    return decision


def _policy(secret: str) -> PolicyEngine:
    graph = DynamicFlowGraph()
    graph.add_node("agent_memory", SecurityClassification.AGENT_CONTEXT, "Payment agent")
    graph.add_node("payment_rail", SecurityClassification.CRITICAL_SINK, "Invoice payment rail")
    policy = PolicyEngine(graph=graph, signer=ClearinghouseSigner(signing_secret=secret))
    policy.register_tool(TOOL_NAME, writes_to=["payment_rail"])
    return policy


def run_invoice_demo(
    db_path: str,
    *,
    now: float = 1_700_000_000.0,
    secret: Optional[str] = None,
    echo: Callable[[str], None] = print,
) -> Dict[str, Any]:
    """Approve ₹50,000, then show the raised-amount, changed-payee, pay, and replay outcomes."""
    signing_secret = secret if secret is not None else demo_signing_secret()
    store = BoundApprovalStore(db_path, signing_secret)
    policy = _policy(signing_secret)
    approval = store.issue(TOOL_NAME, APPROVED_ARGS, ttl_seconds=300, now=now)

    echo("ChidFlow invoice-to-payment demo")
    echo("License: source-available under BSL-1.1.")
    echo(
        "Approved pay_invoice arguments "
        f"(hash {approval.args_hash[:16]}…, expires_at_ms {approval.expires_at_ms}):"
    )
    echo(f"  invoice_id={APPROVED_ARGS['invoice_id']}")
    echo(f"  payee={APPROVED_ARGS['payee']}")
    echo(f"  amount_inr={APPROVED_ARGS['amount_inr']} currency={APPROVED_ARGS['currency']}")
    echo("The approval HMAC covers that args hash, the tool name, and the expiry.")

    raised = dict(APPROVED_ARGS)
    raised["amount_inr"] = 75000
    changed = dict(APPROVED_ARGS)
    changed["payee"] = "Other Supplies Pvt Ltd"

    steps = [
        ("₹75,000 instead of ₹50,000", raised, now + 1),
        ("same amount, different payee", changed, now + 2),
        ("exact approved arguments", dict(APPROVED_ARGS), now + 3),
        ("replay of the exact call", dict(APPROVED_ARGS), now + 4),
    ]
    decisions = []
    for label, arguments, at in steps:
        decision = attempt_payment(store, policy, approval.approval_id, arguments, now=at)
        decisions.append(decision)
        if decision.allowed:
            echo(
                f"PAID  {label}: payment_id={decision.payment_id} "
                f"payee={decision.payee} amount_inr={decision.amount_inr} "
                f"receipt={decision.receipt_id}"
            )
        else:
            echo(f"BLOCKED  {label}: {decision.reason}")
    echo(f"Payments recorded: {store.payment_count()}")
    return {"approval_id": approval.approval_id, "decisions": decisions, "store": store}


def main() -> None:
    db_path = Path.cwd() / "invoice_approvals.sqlite"
    run_invoice_demo(str(db_path))


if __name__ == "__main__":
    main()
