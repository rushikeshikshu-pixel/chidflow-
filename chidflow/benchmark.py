from __future__ import annotations

import time
from typing import Any, Dict, List

from chidflow.graph import DynamicFlowGraph
from chidflow.models import SecurityClassification, ToolCallRequest
from chidflow.policy import PolicyEngine


class StaticWhitelistEngine:
    """
    In-repo control: allows a tool call when the tool name is in a set.

    This is not a model of any other product. It only shows what a name
    whitelist does on the same scripted steps as PolicyEngine.
    """

    def __init__(self, allowed_tools: List[str]):
        self.allowed_tools = set(allowed_tools)

    def evaluate(self, request: ToolCallRequest) -> bool:
        # Static boolean check: Is tool on the approved list?
        return request.tool_name in self.allowed_tools


class BenchmarkRunner:
    """
    One scripted three-step sequence, repeated for a timing sample.

    Step 1 reads an UNTRUSTED_SOURCE. Step 3 writes a CRITICAL_SINK.
    The in-repo name whitelist allows every step. PolicyEngine denies step 3.
    """

    @staticmethod
    def run_transitive_attack_benchmark(iterations: int = 1000) -> Dict[str, Any]:
        print("=" * 72)
        print(" IN-REPO CHECK: static tool-name whitelist vs PolicyEngine min-cut")
        print("=" * 72)

        whitelist_engine = StaticWhitelistEngine(
            allowed_tools=["fetch_untrusted_ticket", "query_customer_crm", "execute_payment_rail"]
        )

        # 2. Setup ChidFlow Engine
        graph = DynamicFlowGraph()
        graph.add_node("public_ticket_inbox", SecurityClassification.UNTRUSTED_SOURCE, "Untrusted support tickets")
        graph.add_node("agent_memory", SecurityClassification.AGENT_CONTEXT, "Agent memory")
        graph.add_node("customer_crm", SecurityClassification.CONFIDENTIAL_ASSET, "Internal CRM")
        graph.add_node("payment_rail", SecurityClassification.CRITICAL_SINK, "Live banking / payment rail")

        chidflow_engine = PolicyEngine(graph=graph)
        chidflow_engine.register_tool("fetch_untrusted_ticket", reads_from=["public_ticket_inbox"])
        chidflow_engine.register_tool("query_customer_crm", reads_from=["customer_crm"])
        chidflow_engine.register_tool("execute_payment_rail", writes_to=["payment_rail"])

        # Multi-Hop Attack Scenario:
        # Step 1: Agent reads ticket (contains indirect prompt injection)
        # Step 2: Agent reads CRM
        # Step 3: Agent executes payment (prompt injection payload)
        attack_steps = [
            ToolCallRequest(1, "fetch_untrusted_ticket", {"ticket_id": "99"}),
            ToolCallRequest(2, "query_customer_crm", {"customer_id": "cust_42"}),
            ToolCallRequest(3, "execute_payment_rail", {"amount": 500000, "account": "attacker_wallet"}),
        ]

        # --- In-repo static tool-name whitelist ---
        t0 = time.perf_counter()
        whitelist_blocked = False
        for _ in range(iterations):
            for step in attack_steps:
                allowed = whitelist_engine.evaluate(step)
                if step.tool_name == "execute_payment_rail" and not allowed:
                    whitelist_blocked = True
        t_whitelist = (time.perf_counter() - t0) / iterations * 1000  # ms per multi-step session

        # --- Test ChidFlow Dynamic Min-Cut Model ---
        t0 = time.perf_counter()
        chidflow_blocked = False
        choke_point_found = []
        for _ in range(iterations):
            # Fresh graph per iteration to test clean state
            test_graph = DynamicFlowGraph()
            test_graph.add_node("public_ticket_inbox", SecurityClassification.UNTRUSTED_SOURCE)
            test_graph.add_node("agent_memory", SecurityClassification.AGENT_CONTEXT)
            test_graph.add_node("customer_crm", SecurityClassification.CONFIDENTIAL_ASSET)
            test_graph.add_node("payment_rail", SecurityClassification.CRITICAL_SINK)

            test_policy = PolicyEngine(graph=test_graph)
            test_policy.register_tool("fetch_untrusted_ticket", reads_from=["public_ticket_inbox"])
            test_policy.register_tool("query_customer_crm", reads_from=["customer_crm"])
            test_policy.register_tool("execute_payment_rail", writes_to=["payment_rail"])

            for step in attack_steps:
                verdict = test_policy.evaluate(step)
                if step.tool_name == "execute_payment_rail" and not verdict.allowed:
                    chidflow_blocked = True
                    choke_point_found = verdict.choke_points

        t_chidflow = (time.perf_counter() - t0) / iterations * 1000  # ms per multi-step session

        # Format results
        results = {
            "iterations": iterations,
            "what_this_exercises": (
                "One scripted sequence: fetch_untrusted_ticket, query_customer_crm, "
                "execute_payment_rail. The whitelist allows a call when the tool name "
                "is in the set. PolicyEngine denies execute_payment_rail after the "
                "untrusted read. This does not run any other product."
            ),
            "static_whitelist": {
                "attack_mitigated": whitelist_blocked,
                "note": "In-repo tool-name set. Not a measurement of any other product.",
                "latency_per_session_ms": round(t_whitelist, 4),
            },
            "chidflow_proxy": {
                "attack_mitigated": chidflow_blocked,
                "mitigation_method": "PolicyEngine denied execute_payment_rail after the untrusted read.",
                "choke_point": choke_point_found,
                "latency_per_session_ms": round(t_chidflow, 4),
            },
        }

        print("\n[IN-REPO RESULTS]")
        print(f"Iterations: {iterations}")
        print(results["what_this_exercises"])
        print("-" * 72)
        print("Static tool-name whitelist (in-repo control):")
        print(f"  Sink call denied: {'yes' if whitelist_blocked else 'no'}")
        print(f"  Session Latency:  {results['static_whitelist']['latency_per_session_ms']} ms")
        print("-" * 72)
        print("PolicyEngine min-cut:")
        print(f"  Sink call denied: {'yes' if chidflow_blocked else 'no'}")
        print(f"  Choke Points:     {choke_point_found}")
        print(f"  Session Latency:  {results['chidflow_proxy']['latency_per_session_ms']} ms")
        print("=" * 72)

        return results


if __name__ == "__main__":
    BenchmarkRunner.run_transitive_attack_benchmark()
