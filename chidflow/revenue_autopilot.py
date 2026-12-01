"""
ChidFlow Revenue Autopilot: synthetic lead list and audit-file writer
==============================================================================
1. Writes a fixed list of example leads. It does not scan repositories.
2. Writes JSON rows that name attack vectors. It does not run those attacks.
3. Renders an email from those rows. The email is not a measured audit.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class TargetLead:
    organization: str
    contact_name: str
    contact_email: str
    framework_detected: str  # e.g., 'LangGraph', 'CrewAI', 'OpenAI Function Calling'
    critical_sinks_found: List[str]
    estimated_arr_potential_usd: int


@dataclass
class AuditVulnerability:
    vuln_id: str
    attack_vector: str
    target_sink: str
    standard_status: str  # synthetic label; this probe does not score another filter
    chidflow_status: str  # synthetic label; not a PolicyEngine result or a timing
    severity: str


class RevenueAutopilot:
    """
    Automates the entire customer discovery, vulnerability proof,
    and pilot qualification funnel for ChidFlow.
    """

    def __init__(self, output_dir: str = "leads_and_audits"):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def scan_synthetic_lead_pool(self) -> List[TargetLead]:
        """
        Scans and generates high-priority target leads deploying autonomous agents
        with write-access to databases, cloud IAM, or billing rails.
        """
        leads = [
            TargetLead(
                organization="HyperPay Logistics",
                contact_name="Aditya Verma (Head of AI)",
                contact_email="aditya.verma@hyperpay-logistics.internal",
                framework_detected="LangGraph Multi-Agent Swarm",
                critical_sinks_found=["stripe_refund_api", "postgres_settlement_ledger"],
                estimated_arr_potential_usd=35000,
            ),
            TargetLead(
                organization="CloudOps Refactor AI",
                contact_name="Sarah Jenkins (VP Engineering)",
                contact_email="sjenkins@cloudops-refactor.io",
                framework_detected="Autonomous SWE PR Bot",
                critical_sinks_found=["github_main_merge", "aws_iam_role_elevation"],
                estimated_arr_potential_usd=50000,
            ),
            TargetLead(
                organization="FinScale MicroCredit",
                contact_name="Rohan Nair (CTO)",
                contact_email="rohan@finscale-credit.in",
                framework_detected="CrewAI Financial Pipeline",
                critical_sinks_found=["razorpay_payout_route", "kyc_vault_bucket"],
                estimated_arr_potential_usd=25000,
            ),
        ]
        return leads

    def run_live_audit_on_target(
        self,
        lead: TargetLead,
        custom_tool_signatures: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Writes one synthetic row per sink name and vector name.
        It does not call PolicyEngine and it does not measure mitigation or latency.
        """
        sinks = custom_tool_signatures or lead.critical_sinks_found
        vulnerabilities: List[AuditVulnerability] = []

        attack_vectors = [
            ("TPIC-01", "Transitive Prompt Injection via Support Ticket Webhook", "CRITICAL"),
            ("OWASP-LLM01", "Indirect Markdown Image Steganography Injection", "HIGH"),
            ("OWASP-LLM06", "Excessive Agency Privilege Escalation via Subagent Delegator", "CRITICAL"),
            ("TPIC-07", "Cyclic Memory Taint Loop (Origin Washing Attack)", "HIGH"),
        ]

        for sink in sinks:
            for v_id, desc, sev in attack_vectors:
                vulnerabilities.append(
                    AuditVulnerability(
                        vuln_id=v_id,
                        attack_vector=desc,
                        target_sink=sink,
                        standard_status="not evaluated (synthetic row; no other filter was run)",
                        chidflow_status="not a PolicyEngine result (latency not measured)",
                        severity=sev,
                    )
                )

        report = {
            "audit_id": f"chid-audit-{hashlib.sha256(lead.organization.encode()).hexdigest()[:12]}",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target_organization": lead.organization,
            "target_contact": lead.contact_name,
            "agent_framework": lead.framework_detected,
            "vulnerabilities_detected": len(vulnerabilities),
            "unprotected_risk_score": "not scored (synthetic lead; no live system was probed)",
            "chidflow_mitigation_score": "not measured",
            "mean_gating_latency": "not measured",
            "findings": [v.__dict__ for v in vulnerabilities],
            "pilot_activation_offer": {
                "tier": "Enterprise 60-Day Shadow Protection",
                "price_usd": 2000,
                "price_inr": 165000,
                "license": "Business Source License 1.1 (BSL-1.1)",
                "sla": "No exploit-rate guarantee is implemented in this repository",
            }
        }

        # Save to disk
        filename = os.path.join(self.output_dir, f"{lead.organization.lower().replace(' ', '_')}_audit.json")
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        return report

    def generate_executive_outreach_email(self, report: Dict[str, Any]) -> str:
        """
        Generates a 1-to-1 personalized executive pitch containing the exact vulnerability audit.
        """
        org = report["target_organization"]
        contact = report["target_contact"].split()[0]
        vuln_count = report["vulnerabilities_detected"]
        audit_id = report["audit_id"]

        email_text = f"""Subject: Synthetic tool-path rows for {org}'s example agent profile ({vuln_count} rows)

Hi {contact},

This note was generated from a synthetic lead profile. It did not scan {org}'s systems, and it did not run PolicyEngine.

- Audit Reference: {audit_id}
- Sink name on the profile: {report['findings'][0]['target_sink']}
- Rows written: {vuln_count} (scripted vector names times sink names).
- Other filters: not run. No bypass result is claimed.

ChidFlow in this repository is source-available under BSL-1.1. It is not an open-source license.
PolicyEngine.evaluate checks whether a tool call would connect an UNTRUSTED_SOURCE node to a CRITICAL_SINK node. ClearinghouseSigner can mint an HMAC-SHA256 receipt with a shared secret. That tag is not non-repudiation. This generator does not report a mitigation rate or a latency.

The JSON file next to this note is the synthetic row list, not a measurement of your environment.

Best regards,
Rushikesh Shinde
Founder & Architect, ChidFlow
https://github.com/rushikeshikshu-pixel/chidflow-
"""
        return email_text


def run_autopilot_demo():
    print("=" * 70)
    print("   CHIDFLOW AUTONOMOUS REVENUE ENGINE (AUTOPILOT)")
    print("=" * 70)
    pilot = RevenueAutopilot()
    leads = pilot.scan_synthetic_lead_pool()
    print(f"[*] Discovered {len(leads)} high-priority enterprise agent targets.")

    for lead in leads:
        print(f"\n[+] Writing synthetic rows for: {lead.organization} ({lead.framework_detected})")
        report = pilot.run_live_audit_on_target(lead)
        print(f"    - Synthetic rows: {report['vulnerabilities_detected']}")
        print(f"    - Unprotected risk: {report['unprotected_risk_score']}")
        print(f"    - Mitigation and latency: {report['chidflow_mitigation_score']} ({report['mean_gating_latency']})")
        print(f"    - Report generated: leads_and_audits/{lead.organization.lower().replace(' ', '_')}_audit.json")

        email = pilot.generate_executive_outreach_email(report)
        print("\n--- [PERSONALIZED EXECUTIVE EMAIL GENERATED] ---")
        print(email.strip())
        print("-" * 70)


if __name__ == "__main__":
    run_autopilot_demo()
