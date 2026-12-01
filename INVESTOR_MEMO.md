# Investment Memo: Chid Technologies

**Company:** Chid Technologies, Inc.  
**Founding Vision:** The Autonomic Nervous System & Execution Clearinghouse for the Autonomous Machine Age.  
**Dual-Product Portfolio:** ChidFlow (Layer 7 Agent Proxy) & ServerWatch (Autonomic Production Autopilot).  
**Stage:** Pre-Seed / Seed ($3.5M Raise).  
**Date:** October 2026.

---

## 1. The Executive Thesis

In the 2010s, software ate the world. Stripe built the abstraction layer that let that software move money (\$70B+).

In the 2020s and 2030s, **software is becoming autonomous.** By 2036, there will be an estimated **900 billion autonomous AI agents and microservices** executing code, querying databases, and triggering financial transactions 24/7.

**The Fatal Bottleneck:**  
Human beings cannot monitor 900 billion non-deterministic machines at 3:00 AM. 
1. This memo does not score any other security or observability product. The in-repo checks are described in section 3.
2. Passive log products and prompt filters are a different shape of tool from a graph check. This repository does not measure them.

**Our Discovery (The Secret):**  
You do not need to police the infinite universe of natural language prompts ($O(\infty)$). You only need to mathematically isolate **the Treasure (the finite $O(1)$ critical sinks: production databases, payment rails, and credentials).**

By applying **Edmonds-Karp Dynamic Min-Cut Graph Theory ($\Phi_t = 0$)**, Chid Technologies unifies **SRE Reliability** and **Cybersecurity** into a single closed-loop autonomic runtime:
* **The incident demo walks a scripted graph. A diagnosis time is not measured in this memo.**
* **Evaluates speculative blast radius before execution.**
* **A safety check can reject a candidate remediation. A remediation time, including any figure under 50 ms, and a zero-risk result are not measured here.**
* **`ClearinghouseSigner` mints an HMAC-SHA256 tag with a shared secret ($\mathcal{R}_t$). Anyone who holds that secret can produce a matching tag. That is not non-repudiation, and no bank or regulator gate is implemented in this repository.**

---

## 2. The Dual-Product Portfolio

```
                            ┌─────────────────────────────────────────┐
                            │            CHID TECHNOLOGIES            │
                            │  "The Autonomic Invariant Architecture" │
                            └────────────────────┬────────────────────┘
                                                 │
                   ┌─────────────────────────────┴─────────────────────────────┐
                   ▼                                                           ▼
         PRODUCT 1: ChidFlow                                         PRODUCT 2: ServerWatch
    ──────────────────────────────────────                      ──────────────────────────────────────
    • Layer 7 AI Agent Execution Proxy                          • Cloud & Production Incident Autopilot
    • Target: AI Engineers & Frameworks (MCP, LangGraph)        • Target: VPs of Engineering, SREs, CISOs
    • Value: "Stripe for Agent Tool Calls"                      • Value: "Self-Operating Production Runtime"
    • Checks untrusted-to-sink reachability in process          • Scripted incident demo; an MTTR change is not measured
    • Wedge: `pip install -e .` from this tree, then the proxy  • Wedge: scripted RCA demo; eBPF is roadmap only
```

---

## 3. What is implemented

The core software is not a theoretical slide deck—it is a functional, tested, and verified platform:

1. **The Dynamic Min-Cut Graph Engine:** In-process Edmonds-Karp evaluation on a directed graph (`chidflow/graph.py`).
2. **Incident autopilot demo:** Scripted causal walk, a safety check, and a closed-loop candidate (`chidflow/autopilot.py`).
3. **Socket sensor:** `chidflow/runtime_sensor.py` is a userspace stand-in. It does not load eBPF and does not drop a kernel socket. Kernel enforcement is on the roadmap.
4. **Cryptographic Clearinghouse Engine:** HMAC receipts (`chidflow/proof.py`). These are not a legal warranty.
5. **The TPIC script:** Ten in-repo tool sequences in `benchmarks/tpic_suite.py`. The result is how many sink calls `PolicyEngine` denies. It does not score any other product.
6. **Tests:** Run `python -m pytest -q` and read the count from that command. Do not treat an old count in this memo as current.
7. **Dashboard:** `examples/dashboard.html` is a scripted page. Its kernel-drop lines are simulated.

---

## 4. What this repository actually runs

The in-repo suites build a small flow graph and call `PolicyEngine.evaluate`. They do not run another company's product, and they do not justify a score against one. The socket check in `runtime_sensor.py` is a Python object. A kernel sensor is listed as later work in the roadmap below, and it is not in the tree.

---

## 5. Market Size & Economic Model

### The Addressable Market (TAM)
* **Cloud Observability & APM Market:** \$28 Billion (Datadog, Dynatrace, New Relic).
* **Enterprise Cyber Defense & EDR:** \$35 Billion (CrowdStrike, Palo Alto, SentinelOne).
* **The Emerging Autonomous Agent Clearinghouse Market:** **\$100+ Billion** by 2035 as trillions of machine-to-machine tool calls require execution clearance.

### The Business Model
1. **Developer wedge (ChidFlow):** Source-available (BSL-1.1) proxy for MCP and LangGraph, with a paid clearinghouse tier described as a business goal, not a live meter in this repo.
2. **Enterprise Production Autopilot (ServerWatch):** \$50k–\$250k Annual Contract Value (ACV) is a pricing goal based on cluster scale. This repository does not measure MTTR and does not implement that contract.

---

## 6. The 18-Month Execution Roadmap

```
PHASE 1: PILOT DEPLOYMENT & DEVELOPER MOMENTUM (Months 1–6)
  • Close 5 paid 14-day pilots with high-scale tech unicorns in Bengaluru (Swiggy, CRED, Razorpay).
  • Publish RFC-001 (VAEP) under the same BSL-1.1 terms as the rest of this tree.
  • Release the TPIC Benchmark publicly to establish Chid Technologies as the authority in agent security.

PHASE 2: ENTERPRISE COMMERCIAL SCALE (Months 6–12)
  • Expand from Bengaluru to US enterprise accounts (Series B–D SaaS and Fintech).
  • Reach $1.2M ARR across 15 enterprise ServerWatch production contracts.
  • Kernel socket enforcement (a native eBPF program) is roadmap work. It is not in this repository.

PHASE 3: THE CLEARINGHOUSE STANDARD (Months 12–18)
  • Partner with upstream payment rails (Stripe, Visa) and database vendors to require VAEP receipts.
  • Reach $3.5M ARR with net revenue retention (NRR) > 140%.
  • Raise Series A ($15M–$20M) at a tier-1 valuation.
```

---

## 7. The Seed Financing Ask

* **Target Raise:** **\$3,500,000 USD** (Seed Round).
* **Use of Funds:**
  * **60% Core Systems Engineering:** graph engine, the bound-approval ledger, and, later, a real eBPF sensor. Kernel enforcement is not in the tree today.
  * **25% Go-To-Market & Pilot Delivery:** 2 Forward-Deployed Solutions Architects in Bengaluru and San Francisco to run 14-day enterprise pilots.
  * **15% Operations, Legal, and RFC Protocol Governance.**

### Summary
Chid Technologies represents the rare convergence of **an urgent enterprise painkiller today** (stopping 3 AM production outages and prompt injections) with **a multi-billion-dollar civilizational monopoly tomorrow** (the clearinghouse for all autonomous machine execution).

We invite you to partner with us to build the Autonomic Nervous System of computing.
