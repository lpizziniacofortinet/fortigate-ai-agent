import json
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.markdown import Markdown
from rich.text import Text
from rich.align import Align

from fortigate_client import FortiGateClient

logger = logging.getLogger("SecurityAudit")

class AuditSeverity:
    CRITICAL = "CRITICAL"  # -15 pts
    HIGH = "HIGH"          # -8 pts
    MEDIUM = "MEDIUM"      # -4 pts
    LOW = "LOW"            # -2 pts
    INFO = "INFO"          # 0 pts

class AuditStatus:
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"  # evidence missing or unreadable: never counts as a pass
    NOT_APPLICABLE = "N/A"  # the feature is readably not in use, so there is nothing to assess


def _unavailable(resp: Any) -> Optional[str]:
    """Returns why a FortiOS response cannot be used as audit evidence, or None if it can."""
    if not isinstance(resp, dict) or not resp:
        return "no response"
    if resp.get("status") not in (None, "success"):
        return str(resp.get("error") or resp.get("message") or f"status '{resp.get('status')}'")
    if resp.get("results") is None:
        return "response contained no results"
    return None


class SecurityAuditFinding:
    """Represents a single security audit check finding."""
    def __init__(
        self,
        rule_id: str,
        category: str,
        title: str,
        severity: str,
        status: str,
        description: str,
        impact: str,
        remediation_steps: str,
        cli_commands: Optional[List[str]] = None,
        raw_evidence: Optional[Dict[str, Any]] = None
    ):
        self.rule_id = rule_id
        self.category = category
        self.title = title
        self.severity = severity
        self.status = status
        self.description = description
        self.impact = impact
        self.remediation_steps = remediation_steps
        self.cli_commands = cli_commands or []
        self.raw_evidence = raw_evidence or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "description": self.description,
            "impact": self.impact,
            "remediation_steps": self.remediation_steps,
            "cli_commands": self.cli_commands,
            "raw_evidence": self.raw_evidence
        }

class PolicyShadowingIssue:
    """Represents a detected firewall policy shadowing / conflict condition."""
    def __init__(
        self,
        shadowed_policy_id: int,
        shadowed_policy_name: str,
        shadowing_policy_id: int,
        shadowing_policy_name: str,
        reason: str,
        recommendation: str,
        cli_reorder_command: str
    ):
        self.shadowed_policy_id = shadowed_policy_id
        self.shadowed_policy_name = shadowed_policy_name
        self.shadowing_policy_id = shadowing_policy_id
        self.shadowing_policy_name = shadowing_policy_name
        self.reason = reason
        self.recommendation = recommendation
        self.cli_reorder_command = cli_reorder_command

    def to_dict(self) -> Dict[str, Any]:
        return {
            "shadowed_policy_id": self.shadowed_policy_id,
            "shadowed_policy_name": self.shadowed_policy_name,
            "shadowing_policy_id": self.shadowing_policy_id,
            "shadowing_policy_name": self.shadowing_policy_name,
            "reason": self.reason,
            "recommendation": self.recommendation,
            "cli_reorder_command": self.cli_reorder_command
        }

class SecurityAuditReport:
    """Comprehensive FortiOS Security Posture & CIS Hardening Benchmark Report."""
    def __init__(
        self,
        hostname: str,
        firmware: str,
        overall_score: Optional[float],
        letter_grade: str,
        findings: List[SecurityAuditFinding],
        shadowing_issues: List[PolicyShadowingIssue],
        execution_time: str
    ):
        self.hostname = hostname
        self.firmware = firmware
        # None when no check could be evaluated; an upper bound when `is_complete` is False
        self.overall_score = None if overall_score is None else round(overall_score, 1)
        self.letter_grade = letter_grade
        self.findings = findings
        self.shadowing_issues = shadowing_issues
        self.execution_time = execution_time

    @property
    def passed_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.PASS)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.WARNING)

    @property
    def failed_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.FAIL)

    @property
    def unknown_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.UNKNOWN)

    @property
    def not_applicable_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.NOT_APPLICABLE)

    @property
    def evaluated_count(self) -> int:
        return len(self.findings) - self.unknown_count - self.not_applicable_count

    @property
    def is_complete(self) -> bool:
        return self.unknown_count == 0

    @property
    def score_label(self) -> str:
        """Human-readable score that never presents partial evidence as a final result."""
        if self.overall_score is None:
            return "Not scored (nothing could be evaluated)"
        prefix = "" if self.is_complete else "at most "
        return f"{prefix}{self.overall_score} / 100"

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.FAIL and f.severity == AuditSeverity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.FAIL and f.severity == AuditSeverity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.FAIL and f.severity == AuditSeverity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.status == AuditStatus.FAIL and f.severity == AuditSeverity.LOW)

    def generate_hardening_playbook(self) -> str:
        """Generates a complete, ready-to-execute FortiOS CLI playbook script."""
        lines = [
            f"# =====================================================================",
            f"# FortiGate Automated Hardening Playbook",
            f"# Target Device: {self.hostname} ({self.firmware})",
            f"# Generated: {self.execution_time}",
            f"# Security Posture Score: {self.score_label} [Grade: {self.letter_grade}]",
            f"# Total Remediation Actions: {self.failed_count + len(self.shadowing_issues)}",
            f"# =====================================================================",
            "",
            "# IMPORTANT: Review and validate all commands before executing on production systems.",
            ""
        ]

        if self.shadowing_issues:
            lines.append("# --- [SECTION 1: FIREWALL POLICY REORDERING & SHADOWING FIXES] ---")
            lines.append("config firewall policy")
            for sh in self.shadowing_issues:
                lines.append(f"    # Fix for: Policy {sh.shadowed_policy_id} shadowed by Policy {sh.shadowing_policy_id}")
                lines.append(f"    # {sh.reason}")
                lines.append(f"    {sh.cli_reorder_command}")
            lines.append("end")
            lines.append("")

        section_num = 2 if self.shadowing_issues else 1
        has_remediation = False
        for finding in self.findings:
            if finding.status in (AuditStatus.FAIL, AuditStatus.WARNING) and finding.cli_commands:
                has_remediation = True
                lines.append(f"# --- [SECTION {section_num}: {finding.rule_id} - {finding.title.upper()}] ---")
                lines.append(f"# Severity: {finding.severity} | Category: {finding.category}")
                lines.append(f"# Impact: {finding.impact}")
                for cmd in finding.cli_commands:
                    lines.append(cmd)
                lines.append("")
                section_num += 1

        if not self.is_complete:
            lines.append(f"# WARNING: {self.unknown_count} check(s) could not be evaluated. This playbook is incomplete:")
            for finding in self.findings:
                if finding.status == AuditStatus.UNKNOWN:
                    lines.append(f"#   - {finding.rule_id}: {finding.title}")
        elif not has_remediation and not self.shadowing_issues:
            lines.append("# ✓ No configuration hardening remediation required. System meets benchmark requirements.")

        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hostname": self.hostname,
            "firmware": self.firmware,
            "execution_time": self.execution_time,
            "overall_score": self.overall_score,
            "letter_grade": self.letter_grade,
            "complete": self.is_complete,
            "summary": {
                "total_checks": len(self.findings),
                "passed": self.passed_count,
                "warnings": self.warning_count,
                "failed": self.failed_count,
                "unknown": self.unknown_count,
                "not_applicable": self.not_applicable_count,
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count
            },
            "shadowing_issues": [s.to_dict() for s in self.shadowing_issues],
            "findings": [f.to_dict() for f in self.findings],
            "hardening_playbook": self.generate_hardening_playbook()
        }

    def to_markdown(self) -> str:
        """Exports the audit report as GitHub-flavored markdown."""
        md = []
        md.append(f"# 🛡️ FortiOS Security Posture & CIS Hardening Benchmark Report")
        md.append(f"**Target Hostname:** `{self.hostname}` | **Firmware:** `{self.firmware}` | **Audit Date:** `{self.execution_time}`\n")
        
        md.append(f"## 📊 Executive Scorecard")
        md.append(f"| Metric | Score / Value | Status |")
        md.append(f"| :--- | :--- | :--- |")
        md.append(f"| **Overall Security Score** | **`{self.score_label}`** | **Grade: {self.letter_grade}** |")
        md.append(f"| **Total Benchmark Rules** | `{len(self.findings)}` | {self.evaluated_count} evaluated |")
        md.append(f"| **Passed Checks** | `{self.passed_count}` | ✅ Compliant |")
        md.append(f"| **Warnings** | `{self.warning_count}` | ⚠️ Non-Blocking |")
        md.append(f"| **Failed Checks** | `{self.failed_count}` (Critical: {self.critical_count}, High: {self.high_count}) | ❌ Action Required |")
        md.append(f"| **Not Applicable** | `{self.not_applicable_count}` | ➖ Feature not in use |")
        md.append(f"| **Not Evaluated** | `{self.unknown_count}` | ❓ Evidence unavailable |")
        md.append(f"| **Policy Shadowing Conflicts** | `{len(self.shadowing_issues)}` | 🔄 Reordering Needed |")
        md.append("\n---\n")

        if self.shadowing_issues:
            md.append("## 🔄 Firewall Policy Shadowing & Order Conflicts")
            md.append("The following policies are rendered inactive or shadowed because an earlier broad policy matches traffic first:\n")
            for sh in self.shadowing_issues:
                md.append(f"- **Shadowed Policy ID {sh.shadowed_policy_id}** (`{sh.shadowed_policy_name}`):")
                md.append(f"  - **Shadowed By:** Policy ID {sh.shadowing_policy_id} (`{sh.shadowing_policy_name}`)")
                md.append(f"  - **Root Cause:** {sh.reason}")
                md.append(f"  - **Fix:** `{sh.cli_reorder_command}`\n")
            md.append("---\n")

        md.append("## 🔍 Detailed Benchmark Findings\n")
        for finding in self.findings:
            icon = "✅" if finding.status == AuditStatus.PASS else {AuditStatus.WARNING: "⚠️", AuditStatus.UNKNOWN: "❓", AuditStatus.NOT_APPLICABLE: "➖"}.get(finding.status, "❌")
            md.append(f"### {icon} [{finding.rule_id}] {finding.title}")
            md.append(f"- **Category:** `{finding.category}` | **Severity:** `{finding.severity}` | **Status:** **`{finding.status}`**")
            md.append(f"- **Observation:** {finding.description}")
            if finding.status not in (AuditStatus.PASS, AuditStatus.NOT_APPLICABLE):
                md.append(f"- **Security Risk / Impact:** {finding.impact}")
                md.append(f"- **Remediation Recommendation:** {finding.remediation_steps}")
                if finding.cli_commands:
                    md.append("```fortios")
                    for cmd in finding.cli_commands:
                        md.append(cmd)
                    md.append("```")
            md.append("")

        md.append("---\n")
        md.append("## 🛠️ Automated FortiOS Hardening Playbook")
        md.append("```fortios")
        md.append(self.generate_hardening_playbook())
        md.append("```")

        return "\n".join(md)


class FortiGateSecurityAuditor:
    """
    Autonomous Security Posture & CIS/FortiOS Hardening Benchmark Engine.
    Performs comprehensive deep inspection across 6 security domains.
    """

    def __init__(self, client: FortiGateClient):
        self.client = client

    def detect_policy_shadowing(self, policies: List[Dict[str, Any]]) -> List[PolicyShadowingIssue]:
        """
        Analyzes the firewall security policy list in sequential evaluation order
        to detect shadowed, unreachable, or conflicting security rules.
        """
        shadowing_issues: List[PolicyShadowingIssue] = []
        enabled_policies = [p for p in policies if isinstance(p, dict) and (p.get("status") == "enable" or "status" not in p)]

        for i in range(len(enabled_policies)):
            p_prior = enabled_policies[i]
            p_prior_id = p_prior.get("policyid", i + 1)
            p_prior_name = p_prior.get("name", f"Policy-{p_prior_id}")
            p_prior_srcintf = [x.get("name", "").lower() for x in p_prior.get("srcintf", [])]
            p_prior_dstintf = [x.get("name", "").lower() for x in p_prior.get("dstintf", [])]
            p_prior_srcaddr = [x.get("name", "").lower() for x in p_prior.get("srcaddr", [])]
            p_prior_dstaddr = [x.get("name", "").lower() for x in p_prior.get("dstaddr", [])]
            p_prior_service = [x.get("name", "").lower() for x in p_prior.get("service", [])]
            p_prior_action = p_prior.get("action", "accept").lower()

            # Check if p_prior is an ultra-broad rule (matches all or interface-any)
            is_broad_prior = (
                ("all" in p_prior_srcaddr or not p_prior_srcaddr) and
                ("all" in p_prior_dstaddr or not p_prior_dstaddr) and
                ("all" in p_prior_service or "any" in p_prior_service or not p_prior_service)
            )

            if not is_broad_prior:
                continue

            for j in range(i + 1, len(enabled_policies)):
                p_later = enabled_policies[j]
                p_later_id = p_later.get("policyid", j + 1)
                p_later_name = p_later.get("name", f"Policy-{p_later_id}")
                p_later_srcintf = [x.get("name", "").lower() for x in p_later.get("srcintf", [])]
                p_later_dstintf = [x.get("name", "").lower() for x in p_later.get("dstintf", [])]
                p_later_action = p_later.get("action", "accept").lower()

                # Check if interface pair matches or overlaps
                intf_overlap = (
                    any(intf in p_prior_srcintf or "any" in p_prior_srcintf for intf in p_later_srcintf) and
                    any(intf in p_prior_dstintf or "any" in p_prior_dstintf for intf in p_later_dstintf)
                )

                if intf_overlap:
                    # Policy p_later is shadowed by p_prior!
                    reason = (
                        f"Prior Policy ID {p_prior_id} ('{p_prior_name}') matches all sources, destinations, and services "
                        f"on overlapping interfaces ({','.join(p_prior_srcintf)} -> {','.join(p_prior_dstintf)}). "
                        f"Subsequent Policy ID {p_later_id} ('{p_later_name}') with action '{p_later_action}' will never be evaluated."
                    )
                    rec = f"Move Policy {p_later_id} before Policy {p_prior_id}, or refine Policy {p_prior_id} to specific addresses/services."
                    cli_cmd = f"move {p_later_id} before {p_prior_id}"

                    shadowing_issues.append(PolicyShadowingIssue(
                        shadowed_policy_id=p_later_id,
                        shadowed_policy_name=p_later_name,
                        shadowing_policy_id=p_prior_id,
                        shadowing_policy_name=p_prior_name,
                        reason=reason,
                        recommendation=rec,
                        cli_reorder_command=cli_cmd
                    ))

        return shadowing_issues

    @staticmethod
    def _classify_sdwan(results: Any) -> tuple:
        """Returns (failing, unreadable) SD-WAN members from list or FortiOS health-check dict responses."""
        failing: List[str] = []
        unreadable: List[str] = []
        if isinstance(results, list):
            members = [(m.get("interface", "member"), m) for m in results if isinstance(m, dict)]
        elif isinstance(results, dict):
            # FortiOS: {health_check_name: {interface: {status, latency, sla_targets_met, ...}}}
            members = [
                (f"{intf} ({check})", m)
                for check, intfs in results.items() if isinstance(intfs, dict)
                for intf, m in intfs.items() if isinstance(m, dict)
            ]
            if results and not members:
                unreadable.append("health-check")
        else:
            return failing, ["health-check"]

        for label, m in members:
            status = str(m.get("status") or "").lower()
            if status == "disable":
                continue
            if m.get("sla_status"):
                if m["sla_status"] != "pass":
                    failing.append(label)
            elif status in ("down", "error"):
                failing.append(label)
            elif status == "up" and m.get("sla_targets_met"):
                continue
            else:
                # Up, but FortiOS did not say that any SLA target is met
                unreadable.append(label)
        return failing, unreadable

    @staticmethod
    def _tunnel_is_up(tunnel: Dict[str, Any]) -> Optional[bool]:
        """True/False from explicit tunnel evidence (every Phase 2 selector must be up), or None."""
        status = str(tunnel.get("status") or "").lower()
        if status == "down" or tunnel.get("link") is False:
            return False
        proxies = tunnel.get("proxyid")
        if isinstance(proxies, list) and proxies:
            states = [str(p.get("status") or "").lower() for p in proxies if isinstance(p, dict)]
            if "down" in states:
                return False
            return True if states and all(st == "up" for st in states) else None
        return True if status == "up" or tunnel.get("link") is True else None

    def run_audit(self) -> SecurityAuditReport:
        """Runs the complete multi-domain security audit and computes the benchmark scorecard."""
        findings: List[SecurityAuditFinding] = []
        
        # 1. Fetch raw telemetry. A failed read is kept as an explicit error, never as empty data.
        def _fetch(fetcher) -> Dict[str, Any]:
            try:
                return fetcher()
            except Exception as e:
                logger.warning(f"Audit evidence unavailable: {e}")
                return {"status": "error", "results": None, "error": str(e)}

        def _unknown(rule_id: str, category: str, title: str, severity: str, reason: str) -> SecurityAuditFinding:
            return SecurityAuditFinding(
                rule_id=rule_id,
                category=category,
                title=title,
                severity=severity,
                status=AuditStatus.UNKNOWN,
                description=f"Not evaluated: {reason}.",
                impact="Posture for this control is unknown. Do not treat it as compliant.",
                remediation_steps="Check API connectivity and the API admin profile's read permissions, then re-run the audit."
            )

        def _not_applicable(rule_id: str, category: str, title: str, severity: str, reason: str) -> SecurityAuditFinding:
            return SecurityAuditFinding(
                rule_id=rule_id,
                category=category,
                title=title,
                severity=severity,
                status=AuditStatus.NOT_APPLICABLE,
                description=reason,
                impact="Not assessed.",
                remediation_steps="None required."
            )

        sys_status = _fetch(self.client.get_system_status)
        sys_res = _fetch(self.client.get_system_resources)
        interfaces = _fetch(self.client.get_interfaces)
        interface_configs = _fetch(self.client.get_interface_configs)
        policies_raw = _fetch(self.client.get_firewall_policies)
        fortiguard = _fetch(self.client.get_fortiguard_status)
        ha_status = _fetch(self.client.get_ha_status)
        sdwan_status = _fetch(self.client.get_sdwan_status)
        vpn_status = _fetch(self.client.get_vpn_status)
        bgp_status = _fetch(self.client.get_bgp_neighbors)
        ospf_status = _fetch(self.client.get_ospf_neighbors)

        # Extract system metadata
        status_res = sys_status.get("results", {}) if isinstance(sys_status, dict) else {}
        if isinstance(status_res, list) and status_res:
            status_res = status_res[0]
        elif not isinstance(status_res, dict):
            status_res = {}

        hostname = status_res.get("hostname") or sys_status.get("hostname", "FortiGate-Unit")
        version = sys_status.get("version") or status_res.get("version", "FortiOS 7.x")
        build = sys_status.get("build") or status_res.get("build", "")
        firmware_str = f"FortiOS {version}" + (f" build {build}" if build else "")

        # -------------------------------------------------------------
        # DOMAIN 1: FIREWALL POLICIES & ACCESS CONTROL
        # -------------------------------------------------------------
        policy_list = policies_raw.get("results", []) if isinstance(policies_raw, dict) else []
        if isinstance(policy_list, dict):
            policy_list = list(policy_list.values())
        elif not isinstance(policy_list, list):
            policy_list = []
        policies_missing = _unavailable(policies_raw)

        # Check SEC-POL-01: Any-to-Any without UTM
        any_any_without_utm = []
        for p in policy_list:
            if not isinstance(p, dict):
                continue
            srcaddr = [x.get("name", "").lower() for x in p.get("srcaddr", [])]
            dstaddr = [x.get("name", "").lower() for x in p.get("dstaddr", [])]
            service = [x.get("name", "").lower() for x in p.get("service", [])]
            action = p.get("action", "accept").lower()
            status = p.get("status", "enable").lower()

            if action == "accept" and status == "enable":
                is_any = ("all" in srcaddr or not srcaddr) and ("all" in dstaddr or not dstaddr) and ("all" in service or "any" in service or not service)
                has_utm = (
                    p.get("utm-status") == "enable" or
                    p.get("utm_status") == "enable" or 
                    bool(p.get("av-profile")) or 
                    bool(p.get("av_profile")) or 
                    bool(p.get("ips-sensor")) or 
                    bool(p.get("ips_sensor")) or 
                    bool(p.get("webfilter-profile")) or 
                    bool(p.get("webfilter_profile")) or 
                    bool(p.get("ssl-ssh-profile")) or
                    bool(p.get("ssl_ssh_profile"))
                )
                if is_any and not has_utm:
                    any_any_without_utm.append(p.get("policyid", p.get("name", "Unknown")))

        if any_any_without_utm:
            cli_cmds = []
            for pid in any_any_without_utm:
                cli_cmds.extend([
                    "config firewall policy",
                    f"    edit {pid}",
                    "        set utm-status enable",
                    '        set ssl-ssh-profile "certificate-inspection"',
                    '        set av-profile "default"',
                    '        set ips-sensor "default"',
                    '        set webfilter-profile "default"',
                    "        set logtraffic all",
                    "    next",
                    "end"
                ])
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-1.1",
                category="Firewall Policy & Access Control",
                title="Permissive Any-to-Any Firewall Rules without Unified Threat Management (UTM)",
                severity=AuditSeverity.CRITICAL,
                status=AuditStatus.FAIL,
                description=f"Detected {len(any_any_without_utm)} enabled firewall policy/policies ({', '.join(map(str, any_any_without_utm))}) matching all traffic (ALL source/dest/service) without AntiVirus, IPS, Web Filter, or SSL inspection profiles.",
                impact="Unrestricted, uninspected traffic can pass through the perimeter, allowing malware propagation, C2 beaconing, and lateral movement.",
                remediation_steps="Apply strict UTM profiles (AV, IPS, Web Filter, SSL Inspection) and enable full session logging on all accepted traffic policies.",
                cli_commands=cli_cmds
            ))
        elif policies_missing:
            findings.append(_unknown(
                "CIS-FOS-1.1", "Firewall Policy & Access Control",
                "Permissive Any-to-Any Firewall Rules without Unified Threat Management (UTM)",
                AuditSeverity.CRITICAL, f"firewall policies could not be read ({policies_missing})"
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-1.1",
                category="Firewall Policy & Access Control",
                title="Permissive Any-to-Any Firewall Rules without Unified Threat Management (UTM)",
                severity=AuditSeverity.CRITICAL,
                status=AuditStatus.PASS,
                description="All active firewall policies have strict service/address constraints or active UTM profiles configured.",
                impact="Zero-Trust traffic inspection verified.",
                remediation_steps="None required."
            ))

        # Check SEC-POL-02: Policy Shadowing & Precedence Analysis
        shadowing_issues = self.detect_policy_shadowing(policy_list)
        if shadowing_issues:
            cli_reorders = ["config firewall policy"]
            for sh in shadowing_issues:
                cli_reorders.append(f"    {sh.cli_reorder_command}")
            cli_reorders.append("end")

            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-1.2",
                category="Firewall Policy & Access Control",
                title="Firewall Policy Precedence Inversion & Rule Shadowing",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.FAIL,
                description=f"Detected {len(shadowing_issues)} shadowed policy condition(s). Specifically, Policy {shadowing_issues[0].shadowed_policy_id} ('{shadowing_issues[0].shadowed_policy_name}') is rendered inactive by earlier broad Policy {shadowing_issues[0].shadowing_policy_id}.",
                impact="Crucial security restrictions (e.g. deny rules or specific routing controls) are bypassed because earlier broad policies match first.",
                remediation_steps="Reorder security policies so granular deny and application rules are evaluated prior to broad catch-all rules.",
                cli_commands=cli_reorders
            ))
        elif policies_missing:
            findings.append(_unknown(
                "CIS-FOS-1.2", "Firewall Policy & Access Control",
                "Firewall Policy Precedence Inversion & Rule Shadowing",
                AuditSeverity.HIGH, f"firewall policies could not be read ({policies_missing})"
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-1.2",
                category="Firewall Policy & Access Control",
                title="Firewall Policy Precedence Inversion & Rule Shadowing",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.PASS,
                description="Firewall policy sequence evaluation is optimal with no shadowed or unreachable rules detected.",
                impact="Rule evaluation integrity maintained.",
                remediation_steps="None required."
            ))

        # Check SEC-POL-03: Stale / Inactive Disabled Policies
        disabled_policies = [p.get("policyid", p.get("name", "Unknown")) for p in policy_list if isinstance(p, dict) and p.get("status") == "disable"]
        if len(disabled_policies) > 3:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-1.3",
                category="Firewall Policy & Access Control",
                title="Accumulation of Stale / Disabled Firewall Policies",
                severity=AuditSeverity.LOW,
                status=AuditStatus.WARNING,
                description=f"Detected {len(disabled_policies)} disabled firewall policy entries ({', '.join(map(str, disabled_policies[:5]))}...).",
                impact="Clutters configuration audits and increases risk of accidental reactivation during change windows.",
                remediation_steps="Audit and permanently decommission inactive or obsolete firewall rules.",
                cli_commands=[f"# Review or purge disabled policies: {', '.join(map(str, disabled_policies))}"]
            ))
        elif policies_missing:
            findings.append(_unknown(
                "CIS-FOS-1.3", "Firewall Policy & Access Control",
                "Accumulation of Stale / Disabled Firewall Policies",
                AuditSeverity.LOW, f"firewall policies could not be read ({policies_missing})"
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-1.3",
                category="Firewall Policy & Access Control",
                title="Accumulation of Stale / Disabled Firewall Policies",
                severity=AuditSeverity.LOW,
                status=AuditStatus.PASS,
                description=f"Firewall policy base is clean ({len(disabled_policies)} disabled policies).",
                impact="Clean audit posture.",
                remediation_steps="None required."
            ))

        # -------------------------------------------------------------
        # DOMAIN 2: MANAGEMENT PLANE & INTERFACE SECURITY
        # -------------------------------------------------------------
        raw_intfs = interfaces.get("results", []) if isinstance(interfaces, dict) else []
        if isinstance(raw_intfs, dict):
            raw_intfs = list(raw_intfs.values())
        elif not isinstance(raw_intfs, list):
            raw_intfs = []

        # `allowaccess` only exists in the CMDB configuration, not in the interface monitor.
        mgmt_missing = _unavailable(interface_configs)
        intf_configs = interface_configs.get("results") if not mgmt_missing else []
        if not isinstance(intf_configs, list) or (not mgmt_missing and not intf_configs):
            mgmt_missing = "no interface configuration returned"
            intf_configs = []

        insecure_mgmt_ports = []
        safe_access = {}
        unread_mgmt_intfs = []
        for intf in intf_configs:
            if not isinstance(intf, dict):
                continue
            name = intf.get("name", "")
            if "allowaccess" not in intf:
                unread_mgmt_intfs.append(name)
                continue
            protocols = str(intf.get("allowaccess") or "").lower().split()
            safe_access[name] = [p for p in protocols if p not in ("http", "telnet")]
            if "http" in protocols:
                insecure_mgmt_ports.append((name, "HTTP"))
            if "telnet" in protocols:
                insecure_mgmt_ports.append((name, "Telnet"))
        if unread_mgmt_intfs and not mgmt_missing:
            mgmt_missing = f"allowaccess missing for: {', '.join(unread_mgmt_intfs)}"

        if insecure_mgmt_ports:
            cli_cmds = []
            for name in dict.fromkeys(n for n, _ in insecure_mgmt_ports):
                keep = " ".join(safe_access[name])
                cli_cmds.extend([
                    "config system interface",
                    f'    edit "{name}"',
                    f"        set allowaccess {keep}" if keep else "        unset allowaccess",
                    "    next",
                    "end"
                ])
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-2.1",
                category="Management Plane & Interface Security",
                title="Insecure Cleartext Administrative Protocols on Network Interfaces",
                severity=AuditSeverity.CRITICAL,
                status=AuditStatus.FAIL,
                description=f"Insecure cleartext management protocols ({', '.join([f'{p} on {n}' for n, p in insecure_mgmt_ports])}) detected on administrative interfaces.",
                impact="Cleartext passwords and session tokens can be intercepted via network sniffing or Man-in-the-Middle (MitM) attacks.",
                remediation_steps="Disable HTTP and Telnet administrative access; enforce TLS 1.3 HTTPS and SSH with public keys.",
                cli_commands=cli_cmds
            ))
        elif mgmt_missing:
            findings.append(_unknown(
                "CIS-FOS-2.1", "Management Plane & Interface Security",
                "Insecure Cleartext Administrative Protocols on Network Interfaces",
                AuditSeverity.CRITICAL, f"interface management access could not be read ({mgmt_missing})"
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-2.1",
                category="Management Plane & Interface Security",
                title="Insecure Cleartext Administrative Protocols on Network Interfaces",
                severity=AuditSeverity.CRITICAL,
                status=AuditStatus.PASS,
                description="No cleartext management protocols (HTTP, Telnet) exposed on network interfaces. HTTPS and SSH enforced.",
                impact="Management plane encrypted in transit.",
                remediation_steps="None required."
            ))

        # Check SEC-MGMT-02: Link state & Interface reachability
        links_missing = _unavailable(interfaces) or (None if raw_intfs else "no interfaces returned")
        link_states = {}
        for intf in raw_intfs:
            if isinstance(intf, dict):
                state = str(intf.get("status") or "").lower()
                if not state and isinstance(intf.get("link"), bool):
                    state = "up" if intf["link"] else "down"
                link_states[intf.get("name", "")] = state

        def _is_wan(intf: Dict[str, Any]) -> bool:
            text = f"{intf.get('name') or ''} {intf.get('description') or ''} {intf.get('alias') or ''}".lower()
            return str(intf.get("role") or "").lower() == "wan" or "wan" in text or "isp" in text

        wan_states = {
            intf.get("name", ""): link_states[intf.get("name", "")]
            for intf in raw_intfs if isinstance(intf, dict) and _is_wan(intf)
        }
        # The configuration knows the interface role, and interfaces the monitor does not list
        for intf in intf_configs:
            if not isinstance(intf, dict) or not _is_wan(intf) or intf.get("vdom", self.client.vdom) != self.client.vdom:
                continue
            if intf.get("type") in ("tunnel", "loopback"):
                continue  # no physical link; tunnels are covered by the VPN check
            name = intf.get("name", "")
            wan_states[name] = "down" if intf.get("status") == "down" else link_states.get(name, "")

        down_wan_links = [name for name, state in wan_states.items() if state == "down"]
        unread_wan_links = [name for name, state in wan_states.items() if state != "down" and state != "up"]
        if unread_wan_links and not links_missing:
            links_missing = f"no link state reported for: {', '.join(unread_wan_links)}"

        if down_wan_links:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-2.2",
                category="Management Plane & Interface Security",
                title="Perimeter WAN / ISP Network Interface Down",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.WARNING,
                description=f"WAN interface(s) ({', '.join(down_wan_links)}) are in a DOWN/Disconnected state.",
                impact="Reduces WAN resilience, invalidates multi-homing failover, or cuts off secondary ISP uplinks.",
                remediation_steps="Check physical fiber/copper cabling, verify carrier upstream circuit, or enable administrative status.",
                cli_commands=[f'config system interface\n    edit "{down_wan_links[0]}"\n        set status up\n    next\nend']
            ))
        elif links_missing:
            findings.append(_unknown(
                "CIS-FOS-2.2", "Management Plane & Interface Security",
                "Perimeter WAN / ISP Network Interface Down",
                AuditSeverity.HIGH, f"interface state could not be read ({links_missing})"
            ))
        elif not wan_states:
            findings.append(_not_applicable(
                "CIS-FOS-2.2", "Management Plane & Interface Security",
                "Perimeter WAN / ISP Network Interface Down",
                AuditSeverity.HIGH,
                "No WAN interface was identified. Set the interface role to 'wan' to include it in this check."
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-2.2",
                category="Management Plane & Interface Security",
                title="Perimeter WAN / ISP Network Interface Down",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.PASS,
                description="All perimeter WAN uplink interfaces are online and operating normally.",
                impact="Full WAN redundancy operational.",
                remediation_steps="None required."
            ))

        # -------------------------------------------------------------
        # DOMAIN 3: FORTIGUARD SECURITY SUBSCRIPTIONS & THREAT ENGINES
        # -------------------------------------------------------------
        fg_res = fortiguard.get("results") if isinstance(fortiguard, dict) else None
        if not isinstance(fg_res, dict):
            fg_res = {}
        av_stat = fg_res.get("antivirus", {}).get("status", "N/A") if isinstance(fg_res.get("antivirus"), dict) else "N/A"
        ips_stat = fg_res.get("ips", {}).get("status", "N/A") if isinstance(fg_res.get("ips"), dict) else "N/A"
        wf_stat = fg_res.get("web_filter", {}).get("status", "N/A") if isinstance(fg_res.get("web_filter"), dict) else "N/A"

        expired_engines = []
        if av_stat != "valid" and av_stat != "N/A":
            expired_engines.append(f"AntiVirus ({av_stat})")
        if ips_stat != "valid" and ips_stat != "N/A":
            expired_engines.append(f"IPS ({ips_stat})")
        if wf_stat != "valid" and wf_stat != "N/A":
            expired_engines.append(f"Web Filter ({wf_stat})")

        unread_engines = [n for n, st in (("AntiVirus", av_stat), ("IPS", ips_stat), ("Web Filter", wf_stat)) if st == "N/A"]
        license_missing = _unavailable(fortiguard) or (
            f"no status reported for {', '.join(unread_engines)}" if unread_engines else None
        )

        if expired_engines:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-3.1",
                category="FortiGuard & Threat Defense",
                title="FortiGuard AI Security Engine Subscriptions Degraded or Expired",
                severity=AuditSeverity.CRITICAL,
                status=AuditStatus.FAIL,
                description=f"The following FortiGuard threat protection engines are not valid: {', '.join(expired_engines)}.",
                impact="Firewall is operating with outdated threat definitions, creating vulnerability to zero-day malware and emerging CVE exploits.",
                remediation_steps="Renew FortiGuard AI-Powered Security Subscriptions and force immediate signature synchronization.",
                cli_commands=[
                    "execute update-now",
                    "diagnose autoupdate status"
                ]
            ))
        elif license_missing:
            findings.append(_unknown(
                "CIS-FOS-3.1", "FortiGuard & Threat Defense",
                "FortiGuard AI Security Engine Subscriptions",
                AuditSeverity.CRITICAL, f"FortiGuard licences could not be read ({license_missing})"
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-3.1",
                category="FortiGuard & Threat Defense",
                title="FortiGuard AI Security Engine Subscriptions",
                severity=AuditSeverity.CRITICAL,
                status=AuditStatus.PASS,
                description=f"FortiGuard licenses are active and current (AV: {av_stat}, IPS: {ips_stat}, Web Filter: {wf_stat}).",
                impact="Next-generation threat defense engines fully active.",
                remediation_steps="None required."
            ))

        # -------------------------------------------------------------
        # DOMAIN 4: HIGH AVAILABILITY & INFRASTRUCTURE RESILIENCY
        # -------------------------------------------------------------
        ha_res = ha_status.get("results") if isinstance(ha_status, dict) else None
        if not isinstance(ha_res, dict):
            ha_res = {}
        ha_sync = ha_res.get("sync_status", "unknown")
        ha_mode = ha_res.get("mode", "unknown")
        ha_missing = _unavailable(ha_status)
        if not ha_missing and "unknown" in (ha_mode, ha_sync):
            ha_missing = "HA mode or checksum state not reported"

        if not ha_missing and ha_mode != "standalone" and ha_sync != "in-sync":
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-4.1",
                category="High Availability & Resiliency",
                title="High Availability (HA) Cluster Configuration Out-of-Sync",
                severity=AuditSeverity.CRITICAL,
                status=AuditStatus.FAIL,
                description=f"HA cluster checksum status is '{ha_sync}'. Secondary peer configuration has diverged from primary master node.",
                impact="Failover will result in split-brain behavior, packet drops, or mismatched firewall security policies.",
                remediation_steps="Force HA configuration resynchronization from the master node.",
                cli_commands=[
                    "diagnose sys ha checksum cluster",
                    "diagnose sys ha checksum recalculate",
                    "execute ha synchronize start"
                ]
            ))
        elif ha_missing:
            findings.append(_unknown(
                "CIS-FOS-4.1", "High Availability & Resiliency",
                "High Availability (HA) Cluster Health & Sync",
                AuditSeverity.CRITICAL, f"HA state could not be read ({ha_missing})"
            ))
        elif ha_mode == "standalone":
            findings.append(_not_applicable(
                "CIS-FOS-4.1", "High Availability & Resiliency",
                "High Availability (HA) Cluster Health & Sync",
                AuditSeverity.CRITICAL,
                "The unit is configured as standalone, so there is no HA failover to assess."
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-4.1",
                category="High Availability & Resiliency",
                title="High Availability (HA) Cluster Health & Sync",
                severity=AuditSeverity.CRITICAL,
                status=AuditStatus.PASS,
                description=f"HA cluster mode is '{ha_mode}' and sync status is '{ha_sync}'. Checksums verified.",
                impact="High availability failover ready.",
                remediation_steps="None required."
            ))

        # Check SEC-INFRA-02: SD-WAN SLA Compliance
        sdwan_missing = _unavailable(sdwan_status)
        failing_sdwan, unread_sdwan = self._classify_sdwan(sdwan_status.get("results") if not sdwan_missing else [])
        if unread_sdwan and not sdwan_missing:
            sdwan_missing = f"no SLA state reported for: {', '.join(unread_sdwan)}"
        if failing_sdwan:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-4.2",
                category="High Availability & Resiliency",
                title="SD-WAN Member Link SLA Violation & Packet Loss",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.WARNING,
                description=f"SD-WAN member(s) ({', '.join(failing_sdwan)}) are failing performance SLA thresholds (high packet loss / latency).",
                impact="Application traffic routed over degraded links experiences jitter, dropped VoIP calls, and slow SaaS performance.",
                remediation_steps="Verify upstream ISP health, adjust SLA jitter/loss targets, or steer critical traffic to healthy WAN paths.",
                cli_commands=[
                    "diagnose sys virtual-wan-link health-check",
                    "diagnose sys virtual-wan-link service"
                ]
            ))
        elif sdwan_missing:
            findings.append(_unknown(
                "CIS-FOS-4.2", "High Availability & Resiliency",
                "SD-WAN Member Link SLA Performance",
                AuditSeverity.HIGH, f"SD-WAN health could not be read ({sdwan_missing})"
            ))
        elif not sdwan_status.get("results"):
            findings.append(_not_applicable(
                "CIS-FOS-4.2", "High Availability & Resiliency",
                "SD-WAN Member Link SLA Performance",
                AuditSeverity.HIGH,
                "No SD-WAN health checks are configured."
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-4.2",
                category="High Availability & Resiliency",
                title="SD-WAN Member Link SLA Performance",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.PASS,
                description="All SD-WAN member links meet target latency, jitter, and packet loss SLA thresholds.",
                impact="Optimal application delivery maintained.",
                remediation_steps="None required."
            ))

        # -------------------------------------------------------------
        # DOMAIN 5: DYNAMIC ROUTING & NEIGHBOR ADJACENCIES
        # -------------------------------------------------------------
        bgp_res = bgp_status.get("results", []) if isinstance(bgp_status, dict) else []
        down_bgp = []
        unread_peers = []
        if isinstance(bgp_res, list):
            for peer in bgp_res:
                if isinstance(peer, dict):
                    state = peer.get("state")
                    neighbor = peer.get("neighbor") or peer.get("neighbor_ip") or "unknown"
                    if not state:
                        unread_peers.append(f"BGP {neighbor}")
                    elif state != "Established":
                        down_bgp.append((neighbor, state))

        ospf_res = ospf_status.get("results", []) if isinstance(ospf_status, dict) else []
        down_ospf = []
        if isinstance(ospf_res, list):
            for nbr in ospf_res:
                if isinstance(nbr, dict):
                    state = nbr.get("state")
                    nbr_id = nbr.get("neighbor_id") or nbr.get("router_id") or nbr.get("neighbor_ip") or "unknown"
                    if not state:
                        unread_peers.append(f"OSPF {nbr_id}")
                    elif state not in ("Full", "2-Way", "Two way"):
                        down_ospf.append((nbr_id, state))

        routing_gaps = [
            f"{proto}: {why}" for proto, why in (("BGP", _unavailable(bgp_status)), ("OSPF", _unavailable(ospf_status))) if why
        ]
        for proto, res in (("BGP", bgp_res), ("OSPF", ospf_res)):
            if res is not None and not isinstance(res, list):
                routing_gaps.append(f"{proto}: unsupported response shape")
        if unread_peers:
            routing_gaps.append(f"no state for {', '.join(unread_peers)}")

        if down_bgp or down_ospf:
            desc_parts = []
            if down_bgp:
                desc_parts.append(f"BGP peer(s) in down state: {', '.join([f'{n} ({s})' for n, s in down_bgp])}")
            if down_ospf:
                desc_parts.append(f"OSPF neighbor(s) in down state: {', '.join([f'{n} ({s})' for n, s in down_ospf])}")
            
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-5.1",
                category="Dynamic Routing & Network Topology",
                title="Dynamic Routing Neighbor Adjacency Degradation (BGP / OSPF)",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.FAIL,
                description="; ".join(desc_parts),
                impact="Dynamic routing convergence failure prevents prefix learning, leading to blackholed traffic or split routing.",
                remediation_steps="Check if dynamic routing ports (BGP TCP 179 / OSPF Proto 89) are blocked by local-in or firewall policies, and verify dynamic routing neighbor authentication.",
                cli_commands=[
                    "get router info bgp summary",
                    "get router info ospf neighbor",
                    "diagnose ip router bgp all enable"
                ]
            ))
        elif routing_gaps:
            findings.append(_unknown(
                "CIS-FOS-5.1", "Dynamic Routing & Network Topology",
                "Dynamic Routing Neighbor Adjacencies (BGP / OSPF)",
                AuditSeverity.HIGH, f"routing neighbors could not be read ({'; '.join(routing_gaps)})"
            ))
        elif not bgp_res and not ospf_res:
            findings.append(_not_applicable(
                "CIS-FOS-5.1", "Dynamic Routing & Network Topology",
                "Dynamic Routing Neighbor Adjacencies (BGP / OSPF)",
                AuditSeverity.HIGH,
                "No BGP or OSPF neighbors are reported. FortiOS does not list an OSPF neighbor that has dropped."
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-5.1",
                category="Dynamic Routing & Network Topology",
                title="Dynamic Routing Neighbor Adjacencies (BGP / OSPF)",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.PASS,
                description="All dynamic routing peers (BGP & OSPF) are fully established and adjacent.",
                impact="Dynamic routing fabric converged.",
                remediation_steps="None required."
            ))

        # -------------------------------------------------------------
        # DOMAIN 6: VPN & REMOTE ACCESS SECURITY
        # -------------------------------------------------------------
        vpn_res = vpn_status.get("results", {}) if isinstance(vpn_status, dict) else {}
        if isinstance(vpn_res, list) and vpn_res:
            vpn_res = vpn_res[0]
        elif not isinstance(vpn_res, dict):
            vpn_res = {}

        ipsec_tunnels = vpn_res.get("ipsec", [])
        if isinstance(ipsec_tunnels, dict):
            ipsec_tunnels = list(ipsec_tunnels.values())
        elif not isinstance(ipsec_tunnels, list):
            ipsec_tunnels = []

        vpn_missing = _unavailable(vpn_status) or vpn_res.get("ipsec_error")
        down_tunnels = []
        unread_tunnels = []
        for t in ipsec_tunnels:
            if isinstance(t, dict):
                name = t.get("name", "vpn")
                state = self._tunnel_is_up(t)
                if state is False:
                    down_tunnels.append(name)
                elif state is None:
                    unread_tunnels.append(name)
        if unread_tunnels and not vpn_missing:
            vpn_missing = f"no state reported for: {', '.join(unread_tunnels)}"

        if down_tunnels:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-6.1",
                category="VPN & Remote Access Security",
                title="IPsec VPN Site-to-Site Tunnel Offline",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.WARNING,
                description=f"Configured IPsec tunnel(s) ({', '.join(down_tunnels)}) are currently DOWN (Phase 1 / Phase 2 SA disconnected).",
                impact="Cross-site secure communications and hybrid cloud connectivity are broken.",
                remediation_steps="Reset Phase 1 negotiation, verify pre-shared key (PSK) matching, and inspect IKE debug logs.",
                cli_commands=[
                    f"diagnose vpn ike gateway clear name {down_tunnels[0]}",
                    "diagnose vpn ipsec tunnel summary"
                ]
            ))
        elif vpn_missing:
            findings.append(_unknown(
                "CIS-FOS-6.1", "VPN & Remote Access Security",
                "IPsec VPN Site-to-Site Tunnel Status",
                AuditSeverity.HIGH, f"IPsec tunnels could not be read ({vpn_missing})"
            ))
        elif not ipsec_tunnels:
            findings.append(_not_applicable(
                "CIS-FOS-6.1", "VPN & Remote Access Security",
                "IPsec VPN Site-to-Site Tunnel Status",
                AuditSeverity.HIGH,
                "No IPsec tunnels are configured."
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-6.1",
                category="VPN & Remote Access Security",
                title="IPsec VPN Site-to-Site Tunnel Status",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.PASS,
                description="All configured IPsec site-to-site tunnels are active and transmitting encrypted traffic.",
                impact="Secure overlay connectivity established.",
                remediation_steps="None required."
            ))

        # Check SEC-SYS-01: System Resource Thresholds
        res_data = sys_res.get("results", {}) if isinstance(sys_res, dict) else {}
        if isinstance(res_data, list) and res_data:
            res_data = res_data[0]
        elif not isinstance(res_data, dict):
            res_data = {}

        def _val(v) -> Optional[float]:
            if isinstance(v, list):
                v = v[0] if v else None
            if isinstance(v, dict):
                v = v.get("current")
            try:
                return float(v)
            except (TypeError, ValueError):
                return None

        cpu_val = _val(res_data.get("cpu"))
        mem_val = _val(res_data.get("mem", res_data.get("memory")))
        resources_missing = _unavailable(sys_res)
        if not resources_missing and (cpu_val is None or mem_val is None):
            resources_missing = "CPU or memory usage not reported"

        if (cpu_val or 0.0) > 80.0 or (mem_val or 0.0) > 80.0:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-7.1",
                category="System & Threat Posture",
                title="Critical System Resource Utilization (CPU/Memory)",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.FAIL,
                description=f"High resource utilization detected (CPU: {cpu_val}%, Memory: {mem_val}%).",
                impact="Risk of kernel conserve mode, session dropping, or firewall responsiveness degradation.",
                remediation_steps="Inspect top talker sessions, check for memory leaks, or optimize UTM inspection modes (proxy vs flow).",
                cli_commands=[
                    "diagnose sys top 2 20",
                    "diagnose hardware sysinfo memory",
                    "diagnose sys session stat"
                ]
            ))
        elif resources_missing:
            findings.append(_unknown(
                "CIS-FOS-7.1", "System & Threat Posture",
                "System Resource Utilization (CPU & Memory)",
                AuditSeverity.HIGH, f"resource usage could not be read ({resources_missing})"
            ))
        else:
            findings.append(SecurityAuditFinding(
                rule_id="CIS-FOS-7.1",
                category="System & Threat Posture",
                title="System Resource Utilization (CPU & Memory)",
                severity=AuditSeverity.HIGH,
                status=AuditStatus.PASS,
                description=f"System resource usage is within healthy parameters (CPU: {cpu_val}%, Memory: {mem_val}%).",
                impact="System stability confirmed.",
                remediation_steps="None required."
            ))

        # -------------------------------------------------------------
        # COMPUTE QUANTITATIVE SCORE & LETTER GRADE
        # -------------------------------------------------------------
        score = 100.0
        for f in findings:
            if f.status == AuditStatus.FAIL:
                if f.severity == AuditSeverity.CRITICAL:
                    score -= 15.0
                elif f.severity == AuditSeverity.HIGH:
                    score -= 8.0
                elif f.severity == AuditSeverity.MEDIUM:
                    score -= 4.0
                elif f.severity == AuditSeverity.LOW:
                    score -= 2.0
            elif f.status == AuditStatus.WARNING:
                score -= 1.5

        # Policy shadowing penalties
        score -= (len(shadowing_issues) * 5.0)

        # Clamp between 0.0 and 100.0
        score = max(0.0, min(100.0, score))

        # Unevaluated checks can only lower the score, so a partial result is an upper bound without a grade.
        unknown_total = sum(1 for f in findings if f.status == AuditStatus.UNKNOWN)
        if all(f.status in (AuditStatus.UNKNOWN, AuditStatus.NOT_APPLICABLE) for f in findings):
            score = None
            grade = "N/A"
        elif unknown_total:
            grade = "INCOMPLETE"
        elif score >= 95.0:
            grade = "A+"
        elif score >= 90.0:
            grade = "A"
        elif score >= 80.0:
            grade = "B"
        elif score >= 70.0:
            grade = "C"
        elif score >= 60.0:
            grade = "D"
        else:
            grade = "F"

        return SecurityAuditReport(
            hostname=hostname,
            firmware=firmware_str,
            overall_score=score,
            letter_grade=grade,
            findings=findings,
            shadowing_issues=shadowing_issues,
            execution_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )

    def print_terminal_report(self, report: SecurityAuditReport, console: Optional[Console] = None):
        """Renders an executive visual scorecard in the Rich console."""
        if console is None:
            console = Console()

        # Header Scorecard
        if report.overall_score is None:
            score_color = "red"
        elif report.overall_score >= 90:
            score_color = "green" if report.is_complete else "yellow"
        else:
            score_color = "yellow" if report.overall_score >= 75 else "red"
        
        score_banner = (
            f"[bold {score_color}]🛡️  FORTIOS SECURITY POSTURE & CIS HARDENING SCORECARD[/bold {score_color}]\n\n"
            f"Overall Security Health Score: [bold {score_color}]{report.score_label}[/bold {score_color}]  "
            f"|  Letter Grade: [bold {score_color}]{report.letter_grade}[/bold {score_color}]\n"
            f"Target Appliance: [bold cyan]{report.hostname}[/bold cyan] ({report.firmware})  |  Date: [white]{report.execution_time}[/white]"
        )
        console.print(Panel(Align.center(score_banner), border_style=score_color, expand=False))

        # Metrics Breakdown Table
        summary_table = Table(title="Benchmark Evaluation Summary", show_header=True, header_style="bold magenta")
        summary_table.add_column("Audit Metric", style="cyan")
        summary_table.add_column("Count", style="white", justify="right")
        summary_table.add_column("Assessment", style="white")

        summary_table.add_row("Total Benchmark Checks", str(len(report.findings)), f"{report.evaluated_count} evaluated")
        summary_table.add_row("Compliant (Passed)", f"[green]{report.passed_count}[/green]", "[green]Meets Best Practices[/green]")
        summary_table.add_row("Warnings", f"[yellow]{report.warning_count}[/yellow]", "[yellow]Non-Blocking Gaps[/yellow]")
        summary_table.add_row("Failed Checks", f"[red]{report.failed_count}[/red]", f"[red]Critical: {report.critical_count}, High: {report.high_count}[/red]")
        if not report.is_complete:
            summary_table.add_row("Not Evaluated", f"[bold yellow]{report.unknown_count}[/bold yellow]", "[yellow]Evidence unavailable[/yellow]")
        if report.not_applicable_count:
            summary_table.add_row("Not Applicable", f"[dim]{report.not_applicable_count}[/dim]", "[dim]Feature not in use[/dim]")
        summary_table.add_row("Policy Shadowing Conflicts", f"[bold red]{len(report.shadowing_issues)}[/bold red]", "[red]Rule Reordering Required[/red]" if report.shadowing_issues else ("[green]Optimal Sequence[/green]" if report.is_complete else "[yellow]None found in readable data[/yellow]"))
        console.print(summary_table)

        # Policy Shadowing Deep-Dive Table
        if report.shadowing_issues:
            console.print("\n[bold red]⚠️  Firewall Policy Precedence & Shadowing Conflicts Detected:[/bold red]")
            sh_table = Table(show_header=True, header_style="bold red")
            sh_table.add_column("Shadowed Policy", style="yellow")
            sh_table.add_column("Shadowed By", style="red")
            sh_table.add_column("Root Cause & Impact", style="white")
            sh_table.add_column("Recommended CLI Fix", style="cyan")

            for sh in report.shadowing_issues:
                sh_table.add_row(
                    f"ID {sh.shadowed_policy_id} ({sh.shadowed_policy_name})",
                    f"ID {sh.shadowing_policy_id} ({sh.shadowing_policy_name})",
                    sh.reason,
                    sh.cli_reorder_command
                )
            console.print(sh_table)

        # Findings Detail Table
        console.print("\n[bold purple]Detailed Security Benchmark Findings:[/bold purple]")
        findings_table = Table(show_header=True, header_style="bold purple")
        findings_table.add_column("Rule ID", style="cyan", width=12)
        findings_table.add_column("Category", style="magenta", width=24)
        findings_table.add_column("Status", width=10)
        findings_table.add_column("Severity", width=10)
        findings_table.add_column("Finding Summary & Action", style="white")

        for f in report.findings:
            if f.status == AuditStatus.PASS:
                status_str = "[green]PASS[/green]"
            elif f.status == AuditStatus.WARNING:
                status_str = "[yellow]WARN[/yellow]"
            elif f.status == AuditStatus.UNKNOWN:
                status_str = "[bold yellow]UNKNOWN[/bold yellow]"
            elif f.status == AuditStatus.NOT_APPLICABLE:
                status_str = "[dim]N/A[/dim]"
            else:
                status_str = "[red]FAIL[/red]"

            sev_color = "red" if f.severity == AuditSeverity.CRITICAL else ("yellow" if f.severity == AuditSeverity.HIGH else "cyan")
            sev_str = f"[{sev_color}]{f.severity}[/{sev_color}]"

            finding_desc = f"[bold]{f.title}[/bold]\n{f.description}"
            if f.status not in (AuditStatus.PASS, AuditStatus.NOT_APPLICABLE) and f.remediation_steps:
                finding_desc += f"\n[bold green]→ Fix:[/bold green] {f.remediation_steps}"

            findings_table.add_row(
                f.rule_id,
                f.category,
                status_str,
                sev_str,
                finding_desc
            )
        console.print(findings_table)
