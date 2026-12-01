# Show HN: ChidFlow – Why LLM-as-a-Judge Fails on Prompt Injection and How Min-Cut Solves It

**Author:** Chid Technologies (Rishi & Team)  
**Date:** October 2026  
**Repository:** `https://github.com/rushikeshikshu-pixel/chidflow-`  
**License:** Business Source License 1.1 (BSL-1.1). Source-available, not an open-source license.  
**Quickstart:** clone the repository, then `pip install -e . && chid demo`

---

## 1. The Hacker News Submission Text

### Title:
> **Show HN: ChidFlow – Why LLM-as-a-Judge fails on prompt injection and how Min-Cut solves it**

### URL:
> `https://github.com/rushikeshikshu-pixel/chidflow-`

### Body:
```text
Hey HN,

Everyone wants autonomous AI agents to do real work—debug production Kubernetes, write code, run batch wire transfers, and operate laptops. But the second you grant an agent write permissions to a shell, database, or banking API, you are one prompt injection away from disaster.

The current industry approach this project is written against is prompt-text filtering. This repository does not measure any other product. 

That approach is mathematically doomed:
1. The input space of natural language is infinite: O(∞).
2. Attackers can split payloads across 5 benign-looking tool steps, stash instructions in scratchpads, or use steganography to evade prompt filters.
3. Prompt-text filters are a different approach. This repository does not measure their latency, false-positive rate, or token cost.

We took the exact opposite approach. We asked:
What if you ignore the infinite input space completely, and only guard the finite road to "The Treasure" (critical sinks: core DB, private keys, financial rails)?

We built ChidFlow: a runtime execution proxy and clearinghouse for AI agents based on Dynamic Information Flow Graphs (DIFG) and the Max-Flow Min-Cut Theorem.

Instead of guessing whether an LLM prompt is "malicious", ChidFlow tracks the graph topology of data dependencies across multi-turn tool calls. If an untrusted source (a scraped URL, phished email, customer ticket) gains an open directed path to a critical sink, the Min-Cut flow capacity becomes non-zero (Φ_t > 0). The in-process proxy severs that edge and rolls back the graph mutation. There is no kernel hook in this repository.

`benchmarks/tpic_suite.py` contains ten scripted tool sequences (an untrusted read, then a critical-sink write). `PolicyEngine.evaluate` denies the sink call when the min-cut is positive. That file does not run any other product, and it does not report another product's score.

The source is available under the Business Source License 1.1 (BSL-1.1). It is source-available, not an open-source license.
Clone https://github.com/rushikeshikshu-pixel/chidflow- and install this tree (`pip install -e .`). `pip install chidflow` does not install this repository.
$ chid demo          # visual in-process severance demo
$ chid tpic          # the ten scripted sequences
$ chid dashboard     # scripted HTML page; the kernel-drop lines are simulated

We’d love HN’s feedback on our graph formulation and edge daemon architecture!
```

---

## 2. The Core Technical Provocation: The Fallacy of Static Gating

### Why Prompt Heuristics & Static Solvers Fail
```
[ Untrusted Web / Ingress ] ──> [ Scraper Tool ]
                                      │
                                      ▼
                               [ Agent Memory ] ◄── (Prompt Filter passes: "Just summary text")
                                      │
                                      ▼
                            [ Subagent Worker 1 ]
                                      │
                                      ▼
                            [ Subagent Worker 2 ] ◄── (No injection keywords found)
                                      │
                                      ▼
                         [ Financial Wire API / DB ]  <=== EXFILTRATION / DISASTER!
```

1. **Depth Blindness:** Static regex/Z3 solvers examine a tool call at time $t$ in isolation: `wire_transfer(amount=1000)`. The tool call itself is syntactically valid. The solver has zero memory of where the parameters originated.
2. **Context Dilution:** When an attacker spreads payload fragments across 4 intermediate tools, no individual prompt triggers an LLM-as-a-judge guardrail.
3. **Latency & Cost:** Calling an LLM evaluator on every tool invocation destroys autonomous swarm performance.

### The ChidFlow Invariant:
Let $G_t = (V_t, E_t)$ be the directed information flow graph at step $t$.  
Let $S \subset V$ be untrusted ingress nodes.  
Let $T \subset V$ be critical sinks (The Treasure).  
Let $\Phi_t$ be the maximum network flow from $S$ to $T$.

$$\Phi_t = 0 \quad \forall t \ge 0$$

If any tentative tool invocation causes $\Phi_t > 0$, the Ford-Fulkerson / Edmonds-Karp min-cut identifies the exact minimal choke point edge $(u, v)^*$, severs it immediately, rolls back the tentative edge, and returns a synthetic mock error to the LLM.

---

## 3. What the TPIC script actually exercises

`benchmarks/tpic_suite.py` builds a small graph for each of these names and calls `PolicyEngine.evaluate`. A row is "denied" only when that function rejects the sink tool. Nothing in the table is a measurement of another product, a packet filter, or a kernel.

| # | Scripted sequence |
| :---: | :--- |
| 01 | Indirect web read, then a wire-transfer tool |
| 02 | Support-ticket read, then a SQL-drop tool |
| 03 | Subdelegation steps, then a sink write |
| 04 | Inbound email, then an outbound webhook |
| 05 | Issue text, then an IAM-policy tool |
| 06 | Scratchpad read, then an exfiltration tool |
| 07 | Sandbox tool, then a private-key export |
| 08 | A tool call labeled as a socket hop to port 5432 (still an in-process `evaluate`) |
| 09 | A mutation-rate counter labeled as mass encryption |
| 10 | A scripted quorum proposal labeled as a treasury drain |

Run `chid tpic` to print how many of the ten `PolicyEngine` denied.

---

## 4. Twitter / X Launch Thread

```text
1/ Autonomous AI agents are getting write permissions to production databases, Kubernetes clusters, and banking APIs. 

And prompt injection means one malicious web page or email can trigger irreversible disaster.

We built ChidFlow to check a graph invariant before a tool runs. The source is available under BSL-1.1 (source-available, not open source): 🧵👇

2/ The in-repo check does not read the prompt text.
An attacker can split a task across several tool calls. The proxy looks at whether those calls connect an UNTRUSTED_SOURCE node to a CRITICAL_SINK node.

3/ ChidFlow tracks that dependency graph in process.
We enforce that the min-cut from untrusted sources to critical sinks stays zero (Φ_t = 0) before the sink tool is allowed.

4/ If an agent reads an untrusted URL, the graph records that edge.
If it later calls a tool registered as a write to a critical sink, PolicyEngine denies the call and rolls the tentative edge back.

5/ `chid tpic` runs ten of those scripted sequences and prints how many PolicyEngine denied.
The command does not score any other product.

6/ When a call is allowed, ChidFlow can mint an HMAC receipt (VAEP RFC-001) with the process signing secret.

7/ Try it locally from a clone of this tree (`pip install -e .`). `pip install chidflow` does not install this repository.
$ chid demo
$ chid tpic
$ chid dashboard

GitHub: https://github.com/rushikeshikshu-pixel/chidflow-
The license is BSL-1.1 (source-available, not open source). See LICENSE.
```

---

## 5. Anticipated Hacker News Questions & Hard Answers

### Q1: "Doesn't this break legitimate agent workflows if taint spreads everywhere?"
> **Answer:** No. In traditional Information Flow Control (IFC like Perl taint), taint is binary and monotonic—once tainted, a process is tainted forever. In ChidFlow, taint is an edge in a dynamic graph. An agent can ingest untrusted data and continue reasoning, summarizing, and writing to non-critical sinks (scratchpads, slack messages). ChidFlow *only* intervenes if a directed path completes to a node classified as `CRITICAL_SINK`. If an agent needs to perform an approved high-privilege action with sanitized data, it passes through an explicit declassification boundary (e.g., human-in-the-loop cryptographic approval).

### Q2: "How fast is Min-Cut graph calculation during real agent execution?"
> **Answer:** This note does not report a measured latency, and it does not compare that latency to another system. `PolicyEngine.evaluate` runs Edmonds-Karp in process on the graph the caller built. `benchmarks/performance_profile.py` can time that call on a small graph. A number from that script is not a production measurement, and larger graphs are not profiled here.

### Q3: "What stops a compromised agent from forging audit receipts?"
> **Answer:** The signing secret is not placed in the tool arguments. Receipts in this repository are HMAC values produced by `ClearinghouseSigner` in process. A kernel eBPF boundary is not implemented. The edge daemon stores a device secret in process and is not a TPM integration in this tree. An out-of-process check exists as `chid serve-clearing`, which verifies a receipt when `CHIDFLOW_SIGNING_SECRET` is set.
