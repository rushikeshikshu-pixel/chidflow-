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
│    Install this tree with `pip install -e .` after cloning the repo.  │
│    `pip install chidflow` is not this package (it is not on PyPI).    │
│    This tree has no `npx @chidflow/proxy` package. No DPU is required. │
├────────────────────────────────────────────────────────────────────────┤
│ 3. THE LOCAL ADAPTER                                                   │
│    `OpenShellSupervisorBridge` only calls PolicyEngine. It does not    │
│    connect to another vendor's supervisor.                             │
├────────────────────────────────────────────────────────────────────────┤
│ 4. THE ECONOMIC CLEARINGHOUSE MOAT                                     │
│    HMAC-SHA256 receipts use a shared secret. That is not              │
│    non-repudiation. No per-call price is metered in this repository.  │
├────────────────────────────────────────────────────────────────────────┤
│ 5. REGULATORY & ENTERPRISE STANDARD (ISO 42001 / EU AI ACT)            │
│    A draft rule: commit side-effects after the reachability check.    │
│    This file does not show that any bank requires these receipts.     │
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

`PolicyEngine.evaluate` runs the reachability gate in process. `ClearinghouseSigner` can then mint an HMAC-SHA256 receipt ($\mathcal{R}_t$) with a shared secret. The tag is not a public-key signature. This file does not state a millisecond figure for that gate. A per-call price, including any figure of $0.001, is not implemented and is not a measured cost.

* There is no live meter in this repository, so this note does not compute ARR from a per-call price.
* A usage-based clearinghouse remains a business goal. It is not a charge this tree collects.

---

## Pillar 5: Regulatory Moat & Compliance Inoculation

`ClearinghouseSigner` produces an HMAC over a tool name, an args hash, and a graph-state hash. Verifying that HMAC shows the receipt was signed with the shared secret. It does not prove a property about another vendor's logs, and it does not by itself satisfy a regulation.
