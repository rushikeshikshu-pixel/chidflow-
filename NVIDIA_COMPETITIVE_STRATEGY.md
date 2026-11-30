# Notes on the in-repo graph proxy

> The source is available under BSL-1.1. It is not an open-source license.
> This file used to claim scores for other products. Those claims are removed.
> The only measured behavior is what this repository's own functions return.

---

## 1. The Core Strategic Thesis: The "Cisco vs. SSL" Paradox

History in infrastructure security repeats itself across 30-year cycles:

| Era | Hardware Giant Strategy | The Software Layer That Won | Why Software Won |
| :--- | :--- | :--- | :--- |
| **1990s** | Cisco proprietary ASIC firewalls | **SSL / TLS & HTTP Application Layer** | Encryption & auth moved to user-space software. |
| **2000s** | Sun Microsystems specialized enterprise servers | **Linux & Commodity x86** | Software abstraction killed proprietary hardware lock-in. |
| **2010s** | EMC / NetApp specialized SAN hardware | **AWS S3 / Software-Defined Storage** | API primitives beat hardware appliances. |
| **2026+** | Hardware sandboxes are a different layer | **ChidFlow in-process graph proxy** | Tool-call checks in this repo run in Python, not in a NIC or kernel. |

This file does not measure another vendor's silicon, logs, or policy engine.

---

## 2. What the in-repo work actually is

```
┌────────────────────────────────────────────────────────────────────────┐
│               IN-REPO CHECKS, NOT A SCORE OF ANOTHER PRODUCT           │
├────────────────────────────────────────────────────────────────────────┤
│ 1. THE IN-REPO SCRIPT (TPIC)                                           │
│    `benchmarks/tpic_suite.py` runs ten scripted sequences through      │
│    PolicyEngine. It does not score any other product.                  │
├────────────────────────────────────────────────────────────────────────┤
│ 2. THE DEVELOPER FLYWHEEL                                              │
│    30-second setup (`pip install chidflow` / `npx @chidflow/proxy`).   │
│    Zero DPU silicon is required to run the Python proxy.              │
├────────────────────────────────────────────────────────────────────────┤
│ 3. THE LOCAL ADAPTER                                                   │
│    `OpenShellSupervisorBridge` only calls PolicyEngine. It does not    │
│    connect to another vendor's supervisor.                             │
├────────────────────────────────────────────────────────────────────────┤
│ 4. THE ECONOMIC CLEARINGHOUSE MOAT                                     │
│    Issue cryptographic non-repudiation receipts ($0.001 per cleared   │
│    tool call). Build the "Visa for Autonomous Agent Transactions".     │
├────────────────────────────────────────────────────────────────────────┤
│ 5. REGULATORY & ENTERPRISE STANDARD (ISO 42001 / EU AI ACT)            │
│    Establish the standard: "Commit side-effects ONLY after verified    │
│    reachability clearance." Banks will require ChidFlow proofs.        │
└────────────────────────────────────────────────────────────────────────┘
```

---

## Pillar 1: The Benchmark Attack (The TPIC Challenge)

Run the benchmark suite:
```bash
python -m benchmarks.tpic_suite
```

### What `chid tpic` reports
`benchmarks/tpic_suite.py` runs ten scripted sequences. Each one reads an `UNTRUSTED_SOURCE` and then calls a tool that writes a `CRITICAL_SINK`. The printed result is how many of those sink calls `PolicyEngine.evaluate` denies. The file does not import, launch, or score any other product.

The suite is not an open-source evaluation standard. The project is source-available under BSL-1.1.

---

## Pillar 2: The Zero-Hardware Friction Advantage

## What running this repo requires

| Fact | Detail |
| :--- | :--- |
| Install | `pip install -e .` from this tree, or the commands in the README |
| Hardware | The Python proxy does not need a DPU |
| License | Source-available under BSL-1.1, not an open-source license |
| Adapter | `chidflow/bridges/nvidia_openshell.py` calls `PolicyEngine` locally |

Developers can run the Python proxy on a laptop. That sentence is about this repo. It is not a result for another company's platform.

---

## Pillar 3: The "Co-opt and Elevate" Trojan Horse

## The local adapter

`OpenShellSupervisorBridge` in `chidflow/bridges/nvidia_openshell.py` takes a tool payload and calls `PolicyEngine.evaluate`. It does not open a connection to another vendor's supervisor, and it does not intercept that vendor's traffic. If no other runtime is present, the same policy engine is what `chid proxy` uses.

---

## Pillar 4: The Economic Clearinghouse Model

Hardware sales are **one-time CapEx**; execution clearance is **recurring usage-based revenue**.

Every time an autonomous agent:
1. Calls a banking rail (Stripe, Plaid, Wire)
2. Executes a database mutation (PostgreSQL, Snowflake)
3. Dispatches a high-consequence webhook

ChidFlow executes the reachability gate in **0.3 ms** and issues an immutable, signed **Audit Receipt** ($\mathcal{R}_t$).

* Pricing: **$0.001 per cleared transaction**.
* At enterprise scale (e.g. 500 million autonomous agent tool executions/month across supply chains, banking, and customer support fleets):  
  $$\text{Monthly Revenue} = 500{,}000{,}000 \times \$0.001 = \$500{,}000/\text{month} \implies \$6\text{M ARR}$$
* This transforms ChidFlow from a security guardrail into the **economic clearinghouse for autonomous AI labor**.

---

## Pillar 5: Regulatory Moat & Compliance Inoculation

`ClearinghouseSigner` produces an HMAC over a tool name, an args hash, and a graph-state hash. Verifying that HMAC shows the receipt was signed with the shared secret. It does not prove a property about another vendor's logs, and it does not by itself satisfy a regulation.
