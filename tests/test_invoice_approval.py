"""Bound invoice approvals: exact args, single use, expiry, and atomic consume."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from chidflow.bound_approval import BoundApprovalStore, CanonicalArgsError, hash_args
from chidflow.graph import DynamicFlowGraph
from chidflow.invoice_demo import APPROVED_ARGS, TOOL_NAME, attempt_payment, run_invoice_demo
from chidflow.models import SecurityClassification
from chidflow.policy import PolicyEngine
from chidflow.proof import ClearinghouseSigner

SECRET = "test-only-invoice-approval-secret"
NOW = 1_700_000_000.0


def _store(tmp_path: Path) -> BoundApprovalStore:
    return BoundApprovalStore(tmp_path / "approvals.sqlite", SECRET)


def _issue(store: BoundApprovalStore, ttl_seconds: float = 300):
    return store.issue(TOOL_NAME, APPROVED_ARGS, ttl_seconds=ttl_seconds, now=NOW)


def test_canonical_hash_ignores_key_order_and_rejects_floats():
    reordered = {
        "currency": "INR",
        "amount_inr": 50000,
        "payee": APPROVED_ARGS["payee"],
        "invoice_id": APPROVED_ARGS["invoice_id"],
    }
    assert hash_args(reordered) == hash_args(APPROVED_ARGS)
    with pytest.raises(CanonicalArgsError):
        hash_args({**APPROVED_ARGS, "amount_inr": 50000.0})


def test_happy_path_pays_exact_arguments_once(tmp_path: Path):
    store = _store(tmp_path)
    approval = _issue(store)
    decision = store.execute(approval.approval_id, TOOL_NAME, APPROVED_ARGS, now=NOW + 1)
    assert decision.allowed
    assert decision.reason == "paid"
    assert decision.amount_inr == 50000
    assert decision.payee == APPROVED_ARGS["payee"]
    assert decision.invoice_id == APPROVED_ARGS["invoice_id"]
    assert store.payment_count() == 1


def test_replay_is_rejected_and_does_not_pay_again(tmp_path: Path):
    store = _store(tmp_path)
    approval = _issue(store)
    first = store.execute(approval.approval_id, TOOL_NAME, APPROVED_ARGS, now=NOW + 1)
    second = store.execute(approval.approval_id, TOOL_NAME, APPROVED_ARGS, now=NOW + 2)
    assert first.allowed
    assert not second.allowed
    assert second.reason == "replay"
    assert store.payment_count() == 1


def test_expired_approval_is_rejected(tmp_path: Path):
    store = _store(tmp_path)
    approval = _issue(store, ttl_seconds=0)
    decision = store.execute(approval.approval_id, TOOL_NAME, APPROVED_ARGS, now=NOW)
    assert not decision.allowed
    assert decision.reason == "expired"
    assert store.payment_count() == 0


def test_amount_mismatch_is_blocked_and_does_not_consume(tmp_path: Path):
    store = _store(tmp_path)
    approval = _issue(store)
    raised = dict(APPROVED_ARGS)
    raised["amount_inr"] = 75000
    blocked = store.execute(approval.approval_id, TOOL_NAME, raised, now=NOW + 1)
    assert not blocked.allowed
    assert blocked.reason == "amount_mismatch"
    paid = store.execute(approval.approval_id, TOOL_NAME, APPROVED_ARGS, now=NOW + 2)
    assert paid.allowed
    assert store.payment_count() == 1


def test_payee_mismatch_is_blocked_and_does_not_consume(tmp_path: Path):
    store = _store(tmp_path)
    approval = _issue(store)
    changed = dict(APPROVED_ARGS)
    changed["payee"] = "Other Supplies Pvt Ltd"
    blocked = store.execute(approval.approval_id, TOOL_NAME, changed, now=NOW + 1)
    assert not blocked.allowed
    assert blocked.reason == "payee_mismatch"
    assert store.payment_count() == 0


def test_concurrent_double_consume_pays_once(tmp_path: Path):
    store = _store(tmp_path)
    approval = _issue(store)
    barrier = threading.Barrier(2)
    outcomes = []

    def worker():
        barrier.wait()
        outcomes.append(
            store.execute(approval.approval_id, TOOL_NAME, dict(APPROVED_ARGS), now=NOW + 1)
        )

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    paid = [item for item in outcomes if item.allowed]
    replayed = [item for item in outcomes if item.reason == "replay"]
    assert len(paid) == 1
    assert len(replayed) == 1
    assert store.payment_count() == 1


def test_invoice_demo_blocks_amount_and_payee_then_pays_once(tmp_path: Path):
    result = run_invoice_demo(
        str(tmp_path / "demo.sqlite"),
        now=NOW,
        secret=SECRET,
        echo=lambda _line: None,
    )
    reasons = [item.reason for item in result["decisions"]]
    assert reasons == ["amount_mismatch", "payee_mismatch", "paid", "replay"]
    paid = result["decisions"][2]
    assert paid.amount_inr == 50000
    assert paid.payee == APPROVED_ARGS["payee"]
    assert paid.receipt_id
    assert result["store"].payment_count() == 1


def test_tainted_session_blocks_payment_without_consuming(tmp_path: Path):
    store = _store(tmp_path)
    approval = _issue(store)
    graph = DynamicFlowGraph()
    graph.add_node("public_web", SecurityClassification.UNTRUSTED_SOURCE, "Untrusted page")
    graph.add_node("agent_memory", SecurityClassification.AGENT_CONTEXT, "Agent")
    graph.add_node("payment_rail", SecurityClassification.CRITICAL_SINK, "Rail")
    graph.add_edge("public_web", "agent_memory", taint_label="read")
    policy = PolicyEngine(graph=graph, signer=ClearinghouseSigner(signing_secret=SECRET))
    policy.register_tool(TOOL_NAME, writes_to=["payment_rail"])

    denied = attempt_payment(store, policy, approval.approval_id, APPROVED_ARGS, now=NOW + 1)
    assert not denied.allowed
    assert denied.reason == "policy_denied"
    assert store.payment_count() == 0

    still_available = store.execute(approval.approval_id, TOOL_NAME, APPROVED_ARGS, now=NOW + 2)
    assert still_available.allowed
