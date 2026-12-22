"""The security audit must never turn missing or unreadable evidence into a pass."""

import unittest

from security_audit import AuditStatus, FortiGateSecurityAuditor
from tests.test_live_api_contract import FakeFortiGate, live_client, ok


def healthy_unit():
    """Live-shaped responses for a healthy standalone-free cluster."""
    return {
        "/monitor/system/status": ok({"hostname": "fgt"}),
        "/monitor/system/resource/usage": ok({"cpu": [{"current": 5}], "mem": [{"current": 40}]}),
        "/monitor/system/interface": ok({"wan1": {"name": "wan1", "alias": "", "link": True}}),
        "/cmdb/system/interface": ok([{"name": "wan1", "allowaccess": "ping https"}]),
        "/cmdb/firewall/policy": ok([{
            "policyid": 1, "status": "enable", "action": "accept", "utm-status": "enable",
            "srcintf": [{"name": "lan"}], "dstintf": [{"name": "wan1"}],
            "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}],
        }]),
        "/monitor/license/status": ok({k: {"status": "licensed"} for k in ("antivirus", "ips", "web_filtering")}),
        "/cmdb/system/ha": ok({"mode": "a-p"}),
        "/monitor/system/ha-checksums": ok([{"checksum": {"all": "x"}}, {"checksum": {"all": "x"}}]),
        "/monitor/virtual-wan/health-check": ok({"dns": {"wan1": {"status": "up", "sla_targets_met": [1]}}}),
        "/monitor/router/bgp/neighbors": ok([{"neighbor_ip": "10.0.0.1", "state": "Established"}]),
        "/monitor/router/ospf/neighbors": ok([{"router_id": "1.1.1.1", "state": "Full"}]),
        "/monitor/vpn/ipsec": ok([{"name": "hq", "proxyid": [{"p2name": "a", "status": "up"}]}]),
        "/monitor/vpn/ssl": ok([]),
    }


class TestAuditEvidence(unittest.TestCase):
    def audit(self, **overrides):
        """Overrides: path -> response, or None to make that path fail."""
        responses = healthy_unit()
        for path, value in overrides.get("change", {}).items():
            if value is None:
                responses.pop(path)
            else:
                responses[path] = value
        FakeFortiGate(responses).install(self)
        report = FortiGateSecurityAuditor(live_client()).run_audit()
        return report, {f.rule_id[-3:]: f for f in report.findings}

    def test_healthy_live_shapes_pass_every_check(self):
        report, rules = self.audit()
        self.assertEqual({r: f.status for r, f in rules.items() if f.status != AuditStatus.PASS}, {})
        self.assertEqual((report.overall_score, report.letter_grade, len(rules)), (100.0, "A+", 11))

    def test_total_failure_is_not_scored(self):
        FakeFortiGate().install(self)
        report = FortiGateSecurityAuditor(live_client()).run_audit()
        self.assertEqual((report.passed_count, report.unknown_count), (0, 11))
        self.assertIsNone(report.overall_score)
        self.assertEqual(report.letter_grade, "N/A")
        self.assertFalse(report.to_dict()["complete"])
        self.assertNotIn("System meets benchmark", report.generate_hardening_playbook())
        self.assertIn("Not scored", report.to_markdown())
        FortiGateSecurityAuditor(live_client()).print_terminal_report(report)

    def test_each_unreadable_source_makes_its_checks_unknown(self):
        cases = {
            "/monitor/system/resource/usage": {"7.1"},
            "/monitor/system/interface": {"2.2"},
            "/cmdb/system/interface": {"2.1"},
            "/cmdb/firewall/policy": {"1.1", "1.2", "1.3"},
            "/monitor/license/status": {"3.1"},
            "/cmdb/system/ha": set(),  # two members with equal checksums are still proof of sync
            "/monitor/system/ha-checksums": {"4.1"},
            "/monitor/virtual-wan/health-check": {"4.2"},
            "/monitor/router/bgp/neighbors": {"5.1"},
            "/monitor/router/ospf/neighbors": {"5.1"},
            "/monitor/vpn/ipsec": {"6.1"},
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                report, rules = self.audit(change={path: None})
                self.assertEqual({r for r, f in rules.items() if f.status == AuditStatus.UNKNOWN}, expected)
                self.assertEqual(report.letter_grade, "INCOMPLETE" if expected else "A+")

    def test_problems_in_live_shapes_are_detected(self):
        cases = [
            ("2.1", "/cmdb/system/interface", ok([{"name": "wan1", "allowaccess": "ping https http"}])),
            ("2.2", "/monitor/system/interface", ok({"wan1": {"name": "wan1", "link": False}})),
            ("3.1", "/monitor/license/status", ok({"antivirus": {"status": "no_license"}})),
            ("4.1", "/monitor/system/ha-checksums", ok([{"checksum": {"all": "x"}}, {"checksum": {"all": "y"}}])),
            ("4.2", "/monitor/virtual-wan/health-check", ok({"dns": {"wan1": {"status": "down"}}})),
            ("5.1", "/monitor/router/ospf/neighbors", ok([{"router_id": "1.1.1.1", "state": "Init"}])),
            ("6.1", "/monitor/vpn/ipsec", ok([{"name": "hq", "proxyid": [{"status": "up"}, {"status": "down"}]}])),
        ]
        for rule, path, response in cases:
            with self.subTest(rule=rule):
                _, rules = self.audit(change={path: response})
                self.assertIn(rules[rule].status, (AuditStatus.FAIL, AuditStatus.WARNING))

    def test_features_not_in_use_are_not_passes(self):
        report, rules = self.audit(change={
            "/cmdb/system/ha": ok({"mode": "standalone"}),
            "/monitor/virtual-wan/health-check": ok({}),
            "/monitor/router/bgp/neighbors": ok([]),
            "/monitor/router/ospf/neighbors": ok([]),
            "/monitor/vpn/ipsec": ok([]),
            "/monitor/system/interface": ok({"port1": {"name": "port1", "link": True}}),
            "/cmdb/system/interface": ok([{"name": "port1", "allowaccess": "ping"}]),
        })
        not_in_use = {r for r, f in rules.items() if f.status == AuditStatus.NOT_APPLICABLE}
        self.assertEqual(not_in_use, {"2.2", "4.1", "4.2", "5.1", "6.1"})
        self.assertEqual((report.passed_count, report.evaluated_count, report.is_complete), (6, 6, True))
        self.assertEqual(report.to_dict()["summary"]["not_applicable"], 5)

    def test_wan_links_are_found_by_role_and_never_assumed_up(self):
        def wan(link, **config):
            config = {"name": "agg1", "role": "wan", "allowaccess": "ping", "status": "up", "vdom": "root", **config}
            monitor = {"port1": {"name": "port1", "link": True}}
            if link is not None:
                monitor["agg1"] = {"name": "agg1", "link": link}
            _, rules = self.audit(change={
                "/monitor/system/interface": ok(monitor), "/cmdb/system/interface": ok([config]),
            })
            return rules["2.2"].status
        self.assertEqual(wan(True), AuditStatus.PASS)
        self.assertEqual(wan(False), AuditStatus.WARNING)
        self.assertEqual(wan(None), AuditStatus.UNKNOWN)
        self.assertEqual(wan(None, status="down"), AuditStatus.WARNING)
        self.assertEqual(wan(None, vdom="other"), AuditStatus.NOT_APPLICABLE)

    def test_known_failure_outranks_missing_evidence(self):
        _, rules = self.audit(change={
            "/monitor/router/bgp/neighbors": ok([{"neighbor_ip": "10.0.0.1", "state": "Active"}]),
            "/monitor/router/ospf/neighbors": None,
        })
        self.assertEqual(rules["5.1"].status, AuditStatus.FAIL)

    def test_http_fix_only_removes_insecure_protocols(self):
        _, rules = self.audit(change={
            "/cmdb/system/interface": ok([{"name": "wan1", "allowaccess": "ping http telnet snmp"}])
        })
        commands = "\n".join(rules["2.1"].cli_commands)
        self.assertIn("set allowaccess ping snmp", commands)
        self.assertNotIn("ssh", commands)


if __name__ == "__main__":
    unittest.main()
