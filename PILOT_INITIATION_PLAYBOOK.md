# Chid Technologies: Enterprise Pilot Initiation Playbook (Step 2)
**B2B Enterprise Go-To-Market & Shadow-Mode Deployment Playbook**
*Document Version: 1.0.0 (Production Release 2026)*

---

## 1. Target Account Profiles & The Bengaluru Wedge

Our initial enterprise beachhead targets **fast-moving fintechs, developer platforms, and high-growth AI startups** whose leadership wants to grant autonomous AI agents write permissions to databases, APIs, and workstations, but whose security/compliance officers are blocking deployment.

### Primary Bengaluru & Global Target List:

| Target Company | Decision Maker | Current Risk & Pain Point | Wedge Solution |
| :--- | :--- | :--- | :--- |
| **Razorpay / Cashfree** | CTO / VP Engineering | Multi-agent customer payouts & merchant reconciliation | Invariant guard on banking payout APIs ($\Phi_t = 0$) |
| **CRED / Juspay** | Head of Infra / CISO | Background agents operating credit ledger systems | Userspace policy check. Kernel socket enforcement is not in this repo. |
| **BrowserStack** | VP Engineering | Remote VM & browser test automation agents | Ambient Edge Daemon protecting SSH keys & host secrets |
| **Hasura / Postman** | CTO / Head of Product | AI agents executing raw GraphQL / SQL queries | DIFG reachability check on sensitive tables |
| **Emerging AI Labs** | Founder / CTO | Autonomous coding / SRE agents modifying prod repos | Scripted incident demo in this repository |

---

## 2. High-Converting Executive Outreach Kit

### Email / LinkedIn DM to CTOs:

**Subject:** `Giving agents DB write access without prompt injection liability`

```text
Hi [First Name],

I noticed your engineering team is actively exploring autonomous multi-agent workflows for [specific use case, e.g. automated reconciliation / SRE debugging].

The common blocker we hear from fintech CTOs in Bengaluru is simple:
The second you grant an agent write permissions to a database or banking API, you are one prompt injection away from unauthorized table drops or wire transfers.

Prompt-text filters are a different approach. This repository does not score them.

We built ChidFlow (backed by ServerWatch): a runtime execution proxy based on Dynamic Information Flow Graphs and Max-Flow Min-Cut reachability.

Instead of guessing whether an LLM prompt is malicious, PolicyEngine checks that the min-cut from untrusted sources to critical sinks is zero (Φ_t = 0) before a sink write. This note does not state a latency. When the check allows the call, ClearinghouseSigner can mint an HMAC-SHA256 receipt with a shared secret. That tag is not a certification under the EU AI Act or RBI rules.

`chid tpic` runs ten scripted sequences and prints how many `PolicyEngine` denies. It does not score any other product.

Could we run a 14-day shadow mode on a staging cluster? Shadow mode in this repo records verdicts and does not block the call. It does not promise a false-positive rate on your traces.

Best,
Rishi
Founder & Chief Architect, Chid Technologies
https://github.com/rushikeshikshu-pixel/chidflow-
```

---

## 3. The 10-Minute CTO Whiteboard / Demo Script

```
[00:00 - 02:00] THE INVERSION
"Every guardrail you've evaluated tries to inspect prompts. That is mathematically doomed.
Language is infinite. The Treasure is finite.
We don't look at the prompt. We look at the Information Flow Graph."

[02:00 - 04:00] THE PROOF (TPIC BENCHMARK)
Run terminal command:
$ chid tpic
"Here are 10 scripted multi-hop sequences in this repo.
`chid tpic` prints how many PolicyEngine denies. It does not run another product."

[04:00 - 07:00] LIVE AUTOPILOT & MISSION CONTROL
Run terminal command:
$ chid dashboard
Open browser to show live canvas graph:
- Trigger external untrusted ingress taint.
- Watch agent attempt lateral movement.
- Watch ChidFlow sever the exact choke point before the database is touched.
- Show the minted cryptographic HMAC-SHA256 receipt.

[07:00 - 10:00] THE ZERO-RISK OFFER (SHADOW MODE)
"We don't ask you to trust us with production traffic today.
We deploy in Shadow Mode (Passive Tap) on your staging environment for 14 days.
This script does not state a latency overhead. The shadow runner records verdicts and does not block the call.
At Day 7, the export is a markdown report of the recorded calls. It is not a measured false-positive rate."
```

---

## 4. One-Page Mutual Shadow-Mode Pilot Agreement (SLA)

### Terms of Pilot Engagement:

1. **Deployment Scope**:
   - Customer deploys ChidFlow in **Passive Shadow Mode** within their staging or testing Kubernetes / ECS environment.
   - ChidFlow observes tool calls, calculates Min-Cut reachability, and logs simulated verdicts.
   - **Zero Traffic Disruption Guarantee**: In Shadow Mode, ChidFlow never blocks or terminates live agent execution.

2. **Performance Benchmarks (Success Criteria)**:
   - **Latency Overhead**: Not stated. This repository does not publish a measured overhead figure.
   - **Accuracy**: Report how PolicyEngine classifies the agreed scripted calls. Do not write a detection percentage into the agreement from this file.
   - **False Positive Rate**: Count disagreements on the agreed benign traces. This file does not claim that count is zero.
   - **Compliance Readiness**: HMAC-SHA256 receipts with a shared secret. That is not legal non-repudiation.

3. **Commercial Conversion**:
   - Upon meeting the performance benchmarks at Day 14, Customer transitions from Shadow Mode to **Active Invariant Enforcement** under an annual enterprise license ($30,000 – $50,000 ARR per cluster).

---

## 5. The 14-Day Implementation Roadmap

```
Day 1 - 2: Architecture Alignment & Asset Classification
  • Identify the customer's "Treasure" (core DB tables, payment APIs, KMS keys).
  • Deploy ChidFlow container or Python middleware in shadow mode:
    `chid shadow --trace-file staging_logs.json`

Day 3 - 6: Passive Tap Monitoring
  • Ingest live staging agent interactions.
  • Do not treat a latency number in this playbook as measured. Time a run if you need a figure, and label it as that run.

Day 7: The Mid-Point Audit Review
  • Generate executive Markdown dossier using `chid shadow --export report.md`.
  • Walk the CTO through detected transitive paths and shadow violations.

Day 8 - 12: Red Team Verification
  • Customer's security team injects adversarial prompts and multi-hop delegation attacks.
  • Confirm the customer's own cases are denied or allowed as the policy graph says. Do not promise a universal interception rate.

Day 13 - 14: Transition to Active Enforcement & Contract Signing
  • Flip switch from Shadow Mode to Active Enforcement (`@client.guard`).
  • Sign annual enterprise agreement.
```
