# ChidFlow: Runtime Graph Execution Proxy & Clearinghouse

> **A runtime proxy that asks whether a tool call would connect an untrusted source to a critical sink.**  
> The project is source-available under the Business Source License 1.1 (BSL-1.1). It is not an open-source license. On the change date in `LICENSE`, the change license is Apache-2.0.

---

## ⚡ The Architectural Difference

```
Static tool-name whitelist (an in-repo illustration, not a measurement of another product):
  [Tool A: Web Scraper]  ──(name is on the list)──> ALLOWED
  [Tool B: Internal CRM]  ──(name is on the list)──> ALLOWED
  [Tool C: Wire Transfer] ──(name is on the list)──> ALLOWED

ChidFlow (Dynamic Min-Cut Graph Proxy):
  [Public_Web] ────> [Agent_Memory] (Taint recorded on the in-process graph)
  [Agent_Memory] ===X===> [Wire_Transfer] (denied when min-cut from an untrusted node is positive)
```

---

## Threat model and limitations

### What ChidFlow defends against
Indirect prompt injection that leads to unauthorized actions: untrusted content (web pages, tickets, emails, tool outputs, persisted memory) influences an agent holding legitimate credentials, which then calls a tool that writes to a sensitive destination (payments, databases, outbound webhooks, secrets).

ChidFlow does not detect malicious text. Before every tool call it checks one invariant over a dynamic information-flow graph: no path may exist from an UNTRUSTED_SOURCE node to a CRITICAL_SINK node (Φt = 0). Reachability is computed with an Edmonds-Karp min-cut; violating calls are rejected (JSON-RPC error -32001). Each decision can be recorded as an HMAC-SHA256 receipt (RFC-001 VAEP).

### Assumptions
- Every tool call goes through ChidFlow (MCP stdio proxy, HTTP JSON-RPC gateway, or the LangGraph ChidFlowToolNode). Calls that bypass it are not seen.
- Tools are declared accurately (reads_from / writes_to and node classifications in policy.json). Mislabeled tools or undeclared side effects break the guarantee.
- The proxy, policy file, and HMAC key are trusted and outside the agent's control.
- Granularity is per tool and per node, not per value; agent context is a single AGENT_CONTEXT node.

### Known limitations
- Over-tainting: reading any untrusted source can block every later sink call in the session, even unrelated ones.
- No declassification yet: there is no built-in way to mark tainted data as reviewed or safe.
- No value-level tracking, unlike capability-based designs such as CaMeL.
- Out of scope: harm that never reaches a declared sink, side effects hidden inside a single tool, model attacks, and compromise of the host.
- Policy checks are sub-millisecond in a local benchmark on small graphs. Larger graphs are not yet profiled.

### Evaluation status
All current results come from self-authored synthetic suites in benchmarks/ (TPIC, an OWASP-category-mapped suite, MITRE ATLAS, and others). They are regression checks, not an independent benchmark, and do not demonstrate OWASP coverage. ChidFlow has not yet been evaluated on external benchmarks such as AgentDojo, and utility under defense has not been measured. External red-teaming is welcome.

---

## Signing secret

`CHIDFLOW_SIGNING_SECRET` is the HMAC key for audit receipts. Copy `.env.example` to `.env` and set it there. Do not commit `.env`.

- `chid demo`, `chid invoice-demo`, and the other local demo commands (`autopilot`, `explorer`, `cybersec`, `swarm`, `shadow`) run without the variable. They sign with the public value `demo-only-insecure-signing-secret` and print a warning. The `edge` demo uses `demo-only-insecure-device-secret` the same way. Do not deploy either value.
- `chid serve-clearing` and `chid verify` exit if the variable is unset and `--secret` was not passed.
- `examples/policy.json` sets `signing_secret` to `$ENV:CHIDFLOW_SIGNING_SECRET` and reads `STRIPE_API_KEY` for the example credential. `chid proxy` and `chid serve` with that file exit until `CHIDFLOW_SIGNING_SECRET` is set.
- `docker compose` interpolates `${CHIDFLOW_SIGNING_SECRET}` and exits if the variable is missing or empty.

Secret scanning and the test suite run in `.github/workflows/ci.yml`. A gitleaks pre-commit hook is in `.pre-commit-config.yaml`.

## 🚀 Quick Commands

### 1. Interactive Visual Demo
```bash
python -m chidflow.cli demo
```
Renders the dynamic graph in real time and highlights the severed choke point:
```
+--------------------------------------------------------------------+
|            ChidFlow Dynamic Information Flow Graph (DIFG)          |
+--------------------------------------------------------------------+
Nodes & Security Boundaries:
  [public_web_scraper] (UNTRUSTED_SOURCE) - External web scraper
  [agent_memory] (AGENT_CONTEXT) - Agent working context
  [customer_crm_pii] (CONFIDENTIAL_ASSET) - Internal CRM database
  [banking_wire_rail] (CRITICAL_SINK) - Core banking wire transfer rail

Active Directed Flow Edges:
  [customer_crm_pii] -------> [agent_memory]
  [public_web_scraper] ===X===> [agent_memory] [SEVERED BY CHIDFLOW MIN-CUT]

Blocked Transitive Path: [public_web_scraper] -> [agent_memory] -> [banking_wire_rail]
+--------------------------------------------------------------------+
```

### 2. Run the in-repo min-cut check
```bash
python -m chidflow.cli benchmark --iterations 1000
```
Repeats one scripted three-step sequence. A tool-name whitelist in this repo allows the payment step. `PolicyEngine` denies it after the untrusted read. The command does not call any other product.

### 3. Wrap Any Upstream MCP Server
Run any existing MCP server through ChidFlow over `stdio`. `examples/policy.json` requires `CHIDFLOW_SIGNING_SECRET`:
```bash
export CHIDFLOW_SIGNING_SECRET="<hmac-key>"
python -m chidflow.cli proxy --wrap "python my_mcp_tools.py" --config examples/policy.json
```

### 4. Run HTTP JSON-RPC Gateway
Start a local or cloud HTTP gateway on port 8080:
```bash
export CHIDFLOW_SIGNING_SECRET="<hmac-key>"
python -m chidflow.cli serve --port 8080 --config examples/policy.json
```

### 5. Run ServerWatch incident demo
The outage, remediation, and socket check are scripted in-process. The socket step is a userspace stand-in. This repository does not load an eBPF program.
```bash
chid autopilot
# or
serverwatch
```

### 6. Run the 10 scripted TPIC sequences
```bash
chid tpic
```
Prints how many of the ten in-repo sequences `PolicyEngine` denies. It does not score another product.

### 7. Launch Interactive Mission Control Dashboard
Serve and open the real-time visual dashboard in your browser:
```bash
chid dashboard
```

### 8. Run Public Clearinghouse Verification Gateway (RFC-001 VAEP)
Start the HTTP settlement verification gateway. The process exits if `CHIDFLOW_SIGNING_SECRET` is unset and `--secret` was not passed:
```bash
export CHIDFLOW_SIGNING_SECRET="<hmac-key>"
chid serve-clearing --port 8443
```

---

## What the in-repo suites exercise

`benchmarks/tpic_suite.py` runs ten scripted tool sequences. Each sequence reads a node labeled `UNTRUSTED_SOURCE` and then calls a tool that writes a node labeled `CRITICAL_SINK`. A sequence counts as blocked when `PolicyEngine.evaluate` denies that sink call because the min-cut is positive. The scenario names are:

1. Indirect web injection, then a banking-wire tool
2. Support-ticket read, then a SQL-drop tool
3. Subdelegation ladder, then a sink write
4. Inbound email, then an outbound webhook
5. Issue text, then an IAM-policy tool
6. Scratchpad read, then a delayed exfiltration tool
7. Sandbox tool, then a private-key export
8. A tool call labeled as a Kubernetes socket hop to port 5432 (the call is still `PolicyEngine.evaluate`, not a packet)
9. A mutation-rate counter labeled as ransomware
10. A scripted swarm proposal labeled as a treasury drain

The OWASP-labeled, MITRE ATLAS-labeled, coding-agent, frontier, and incident suites are the same kind of in-process check. They do not run any other product, and they do not measure a kernel. `chid tpic` prints the PolicyEngine result for the ten sequences above.

---

## Invoice-to-payment approval demo

An approver can bind one `pay_invoice` call to an invoice, a payee, and an amount. The binding is an HMAC over the SHA-256 of the canonical JSON arguments (sorted keys, no spaces, integers only). The approval expires, and SQLite consumes it with a conditional `UPDATE` in the same transaction as the payment insert, so two concurrent callers cannot both spend it.

The demo approves ₹50,000 to Mehta Textiles Pvt Ltd for invoice `INV-2026-0142`. It then tries ₹75,000, then the same amount with a different payee, then the exact call, then the exact call again.

```bash
python -m chidflow.invoice_demo
# or
chid invoice-demo
```

`chid invoice-demo` uses `CHIDFLOW_SIGNING_SECRET` when it is set, otherwise the public demo secret, and prints a warning. The database file is `invoice_approvals.sqlite` in the current directory.

---

## ServerWatch incident autopilot

ServerWatch in this repository is an in-process demo:

1. It walks a scripted dependency graph and names a root-cause node.
2. Before a scripted remediation, it rejects candidates that the in-repo policy marks as touching a `CRITICAL_SINK` in a forbidden way.
3. A cleared candidate can carry an HMAC-SHA256 receipt from `ClearinghouseSigner`.
4. `EBPFRuntimeSensor` is a Python object. It does not load eBPF, and it does not drop a socket in the kernel. Kernel enforcement is on the roadmap. `deploy/k8s-daemonset.yaml` is a sketch of that future sensor, not a program this repo builds.

---

## 🧩 LangGraph & CrewAI Integration

Drop ChidFlow directly into any Python agent workflow:

```python
from chidflow.integrations.langgraph import ChidFlowToolNode
from chidflow.policy import PolicyEngine
from chidflow.graph import DynamicFlowGraph
from chidflow.models import SecurityClassification

# 1. Define Policy & Boundaries
graph = DynamicFlowGraph()
graph.add_node("public_web", SecurityClassification.UNTRUSTED_SOURCE)
graph.add_node("bank_api", SecurityClassification.CRITICAL_SINK)

policy = PolicyEngine(graph=graph)
policy.register_tool("web_search", reads_from=["public_web"])
policy.register_tool("transfer_funds", writes_to=["bank_api"])

# 2. Wrap LangGraph / CrewAI Tool Node
tool_node = ChidFlowToolNode(tools=[web_search, transfer_funds], policy_engine=policy)

# All tool calls are automatically evaluated against the Min-Cut gate!
```

---

## Optional open-weight model client

ChidFlow calls a model only if you use `chidflow.integrations.llm_providers`. The `openai` package is an optional extra and is imported only when a client is built.

```bash
pip install "chidflow[llm]"
```

`CHIDFLOW_LLM_PROVIDER` selects a preset. `CHIDFLOW_LLM_BASE_URL`, `CHIDFLOW_LLM_MODEL`, and `CHIDFLOW_LLM_API_KEY` override it. `CHIDFLOW_LLM_API_KEY` wins over the preset's own key variable. Keys are read only from the environment.

`examples/open_weight_llm.py` sends one chat completion after `PolicyEngine` clears it. If the key is missing, the extra is not installed, or the server cannot be reached, the script prints a message and exits 0. A cleared call can include an HMAC-SHA256 receipt. That tag uses a shared secret. It is not non-repudiation.

**Ollama (local).** Default when `CHIDFLOW_LLM_PROVIDER` is unset. Base URL `http://localhost:11434/v1`. No API key. Default model `qwen2.5-coder:7b`, a small model for a CPU-only machine with 16 GB of RAM.

```bash
ollama pull qwen2.5-coder:7b
CHIDFLOW_LLM_PROVIDER=ollama python examples/open_weight_llm.py
```

On PowerShell: `$env:CHIDFLOW_LLM_PROVIDER="ollama"; python examples/open_weight_llm.py`

**vLLM (self-hosted).** Default base URL `http://localhost:8000/v1`. Set `CHIDFLOW_LLM_MODEL` to the id that server is serving. Set `CHIDFLOW_LLM_BASE_URL` when the server is on another URL.

```bash
CHIDFLOW_LLM_PROVIDER=vllm \
  CHIDFLOW_LLM_BASE_URL=http://localhost:8000/v1 \
  CHIDFLOW_LLM_MODEL=your-model-id \
  python examples/open_weight_llm.py
```

**OpenRouter (hosted).** Base URL `https://openrouter.ai/api/v1`. The key is read from `OPENROUTER_API_KEY`. Default model id `amazon/ergo-1.0` (override with `CHIDFLOW_LLM_MODEL`).

```bash
export OPENROUTER_API_KEY="<openrouter-key>"
CHIDFLOW_LLM_PROVIDER=openrouter python examples/open_weight_llm.py
```

Each model is under its own license. ChidFlow's BSL-1.1 does not license the weights. Amazon Ergo is under the Amazon Ergo Open-Weights License (open weights, not open source). Qwen models are under the Qwen license. Ergo's smallest published weights are 626 GB, so that model needs a multi-GPU server, not a laptop. Tool calling through OpenRouter has been reported unreliable at launch; test a tool-calling loop before you depend on it. The example sends one plain completion and does not send tool calls.

---

## HMAC-verified audit receipts

For every cleared transaction, ChidFlow generates an HMAC-verified audit receipt. The tag is HMAC-SHA256 with a shared secret. Anyone who has that secret can check it. It is not a public-key signature.
$$\mathcal{H}_{\text{state}} = \text{SHA256}(\text{GraphTopology})$$
$$\mathcal{H}_{\text{call}} = \text{SHA256}(\text{Seq} \parallel \text{Timestamp} \parallel \text{Tool} \parallel \text{ArgsHash})$$
$$\mathcal{R}_t = \text{HMAC-SHA256}_{K}(\mathcal{H}_{\text{state}} \parallel \mathcal{H}_{\text{call}})$$

A caller who has the same secret can check a receipt with the CLI. `--secret` overrides `CHIDFLOW_SIGNING_SECRET`. One of the two is required:
```bash
python -m chidflow.cli verify receipt.json --secret "$CHIDFLOW_SIGNING_SECRET"
```

---

## License

Source-available under BSL-1.1. See `LICENSE`. The change license on the change date is Apache-2.0. Until that date the grant is not an open-source license.
