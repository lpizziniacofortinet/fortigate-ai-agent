"""Replays every response set recorded from a real FortiGate (see docs/fixtures.md)."""

import json
import unittest

from devtools.fortios_fixtures import FIXTURE_ROOT, READS, ReplayClient
from security_audit import AuditStatus, FortiGateSecurityAuditor

RECORDINGS = sorted(m.parent for m in FIXTURE_ROOT.glob("*/manifest.json"))

# Requests each audit check depends on
AUDIT_SOURCES = {
    "CIS-FOS-1.1": ["/cmdb/firewall/policy"],
    "CIS-FOS-1.2": ["/cmdb/firewall/policy"],
    "CIS-FOS-1.3": ["/cmdb/firewall/policy"],
    "CIS-FOS-2.1": ["/cmdb/system/interface"],
    "CIS-FOS-2.2": ["/monitor/system/interface"],
    "CIS-FOS-3.1": ["/monitor/license/status"],
    "CIS-FOS-4.1": ["/cmdb/system/ha"],
    "CIS-FOS-4.2": ["/monitor/virtual-wan/health-check"],
    "CIS-FOS-5.1": ["/monitor/router/bgp/neighbors", "/monitor/router/ospf/neighbors"],
    "CIS-FOS-6.1": ["/monitor/vpn/ipsec"],
    "CIS-FOS-7.1": ["/monitor/system/resource/usage"],
}


@unittest.skipUnless(RECORDINGS, "No recordings yet: run `python3 -m devtools.fortios_fixtures --label <name>` against a lab unit")
class TestRecordedFixtures(unittest.TestCase):
    def test_every_read_method_handles_the_real_responses(self):
        for directory in RECORDINGS:
            for name, read in READS.items():
                with self.subTest(recording=directory.name, read=name):
                    try:
                        json.dumps(read(ReplayClient(directory)))
                    except ConnectionError:
                        pass  # the device itself refused this request

    def test_log_entries_are_unique_and_of_the_requested_kind(self):
        for directory in RECORDINGS:
            for log_type, subtype in (("event", None), ("vpn", "vpn"), ("traffic", "forward")):
                with self.subTest(recording=directory.name, log_type=log_type):
                    entries = ReplayClient(directory).get_system_logs(log_type, 5)["results"]
                    keys = [json.dumps({k: v for k, v in e.items() if k != "_metadata"}, sort_keys=True) for e in entries]
                    self.assertEqual(len(keys), len(set(keys)))
                    if subtype:
                        self.assertLessEqual({e["subtype"] for e in entries}, {subtype})

    def test_audit_understands_everything_the_device_answered(self):
        for directory in RECORDINGS:
            client = ReplayClient(directory)
            answered = {p for p, x in client.exchanges.items() if x["http_status"] == 200}
            for finding in FortiGateSecurityAuditor(client).run_audit().findings:
                with self.subTest(recording=directory.name, rule=finding.rule_id):
                    if not answered.issuperset(AUDIT_SOURCES[finding.rule_id]):
                        self.assertNotEqual(finding.status, AuditStatus.PASS, "passed without evidence")
                    elif finding.rule_id not in client.manifest["expected_unknown"]:
                        self.assertNotEqual(finding.status, AuditStatus.UNKNOWN, finding.description)


if __name__ == "__main__":
    unittest.main()
