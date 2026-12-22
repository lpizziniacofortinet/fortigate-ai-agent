"""Records from a fake FortiGate over HTTP and checks what would be published."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from devtools.fortios_fixtures import READS, RecordingClient, ReplayClient, Sanitizer, SensitiveDataError, record
from security_audit import FortiGateSecurityAuditor
from tests.test_audit_evidence import healthy_unit
from tests.test_live_api_contract import ok

SENSITIVE = [
    "acme-fw-paris", "FG100F0000000001", "10.20.30.40", "203.0.113.77", "2001:470::99", "AcmeBranch", "to-acme-hq",
    "j.martin", "j.martin@acme.example", "s3cr3t-value", "ENC AbCd1234", "00:09:0f:12:34:56", "Acme SARL", "65123",
    "tenant-acme", "Blocked file invoice.pdf", "lab-token-123",
]


def lab_unit():
    unit = healthy_unit()
    unit["/monitor/system/status"] = ok({"hostname": "acme-fw-paris", "model_name": "FortiGate"})
    unit["/monitor/system/interface"] = ok({
        "wan1": {"name": "wan1", "alias": "to-acme-hq", "ip": "203.0.113.77", "mask": 24, "link": True, "mac": "00:09:0f:12:34:56"},
        "AcmeBranch": {"name": "AcmeBranch", "link": True, "ip": "10.20.30.40"},
    })
    unit["/cmdb/system/interface"] = ok([
        {"name": "wan1", "allowaccess": "ping https", "ip": "203.0.113.77 255.255.255.0"},
        {"name": "AcmeBranch", "allowaccess": "ping", "ip": "10.20.30.40 255.255.0.0", "password": "ENC AbCd1234"},
    ])
    unit["/cmdb/firewall/policy"]["results"][0].update(
        {"name": "Allow j.martin", "comments": "s3cr3t-value", "dstintf": [{"name": "AcmeBranch"}]}
    )
    unit["/cmdb/system/ha"] = ok({"mode": "a-p", "group-name": "Acme SARL", "password": "s3cr3t-value"})
    checksum = {"global": "aa11bb22", "root": "cc33dd44", "tenant-acme": "ee55ff66"}
    unit["/monitor/system/ha-checksums"] = ok([{"serial_no": "FG100F0000000001", "checksum": checksum}] * 2)
    unit["/monitor/virtual-wan/health-check"] = ok({"to-acme-hq": {"AcmeBranch": {"status": "up", "sla_targets_met": [1]}}})
    unit["/monitor/router/bgp/neighbors"] = ok([{"neighbor_ip": "2001:470::99", "remote_as": 65123, "state": "Established"}])
    unit["/monitor/vpn/ssl"] = ok([{"index": 1, "user_name": "j.martin", "remote_host": "203.0.113.77"}])
    unit["/monitor/license/status"]["results"]["forticare"] = {"account": "j.martin@acme.example", "company": "Acme SARL"}
    unit["/log/memory/event/system"] = ok([{"date": "2026-12-01", "time": "10:00:00", "level": "notice", "user": "j.martin"}])
    unit["/log/memory/virus/raw"] = (
        'date=2026-12-01 time=10:00:00 level="warning" srcip=10.20.30.40 msg="Blocked file invoice.pdf" user="j.martin"\n'
    )
    for body in unit.values():
        if isinstance(body, dict):
            body.update({"serial": "FG100F0000000001", "version": "v7.4.5", "build": 2702, "vdom": "tenant-acme"})
    return unit


class TestFixtureRecorder(unittest.TestCase):
    def setUp(self):
        unit, self.requests = lab_unit(), []
        requests_seen = self.requests

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                path = self.path.split("?")[0].removeprefix("/api/v2")
                requests_seen.append(("GET", path))
                body = unit.get(path)
                data = body.encode() if isinstance(body, str) else json.dumps(body or {"status": "error"}).encode()
                self.send_response(404 if body is None else 200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                requests_seen.append(("WRITE", self.path))

            do_PUT = do_DELETE = do_POST

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def client(self):
        return RecordingClient("127.0.0.1", "lab-token-123", port=self.server.server_port, use_ssl=False, vdom="tenant-acme")

    def test_recording_is_sanitized_read_only_and_replayable(self):
        live = self.client()
        directory, _, statuses = record(live, "unit-test", self.root)
        self.assertEqual(directory.name, "v7.4.5-unit-test")

        published = "\n".join(f.name + f.read_text(encoding="utf-8") for f in directory.iterdir())
        self.assertEqual([v for v in SENSITIVE if v in published], [])

        self.assertEqual({method for method, _ in self.requests}, {"GET"})
        self.assertEqual(len(self.requests), len(set(self.requests)), "each endpoint is read once")
        self.assertNotIn("/monitor/system/config/backup", statuses)

        replay = ReplayClient(directory)
        def verdicts(client):
            return {f.rule_id: f.status for f in FortiGateSecurityAuditor(client).run_audit().findings}
        self.assertEqual(verdicts(replay), verdicts(live))
        self.assertEqual(set(verdicts(replay).values()), {"PASS"})
        for name, read in READS.items():
            with self.subTest(read=name):
                try:
                    read(replay)
                except ConnectionError:
                    pass
        self.assertEqual(replay.get_system_logs("security")["results"][0]["level"], "warning")

    def test_references_between_objects_survive(self):
        directory, _, _ = record(self.client(), "unit-test", self.root)
        replay = ReplayClient(directory)
        used = replay.get_firewall_policies()["results"][0]["dstintf"][0]["name"]
        self.assertIn(used, [i["name"] for i in replay.get_interface_configs()["results"]])
        self.assertIn(used, replay.get_interfaces()["results"])

    def test_nothing_is_overwritten_and_labels_are_restricted(self):
        record(self.client(), "unit-test", self.root)
        with self.assertRaises(FileExistsError):
            record(self.client(), "unit-test", self.root)
        with self.assertRaises(ValueError):
            record(self.client(), "../Acme", self.root)

    def sanitize(self, *bodies, allowed=frozenset()):
        sanitizer = Sanitizer()
        documents = {f"/r{i}": sanitizer.body(f"/r{i}", ok(b)) for i, b in enumerate(bodies)}
        return [d["results"] for d in sanitizer.finalize(documents, allowed).values()]

    def test_harmless_number_equal_to_replaced_text_is_kept(self):
        self.assertEqual(self.sanitize({"speed": "10000"}, {"tx_packets": 10000})[1], {"tx_packets": 10000})

    def test_identifying_numbers_are_removed_everywhere(self):
        first, second = self.sanitize({"peer_asn_copy": 65123, "count": 7}, {"remote_as": 65123})
        self.assertEqual(first, {"peer_asn_copy": 0, "count": 7})
        self.assertNotEqual(second["remote_as"], 65123)

    def test_name_inside_a_kept_value_is_removed_whatever_the_order(self):
        first, _ = self.sanitize({"logdesc": "tunnel acme-hq down"}, {"name": "acme-hq"})
        self.assertEqual(first, {"logdesc": "text-removed"})

    def test_names_used_as_unexpected_dict_keys_are_located(self):
        body = {"items": [{"acme-branch-1": {"name": "acme-branch-1"}}]}
        with self.assertRaises(SensitiveDataError) as ctx:
            self.sanitize(body)
        self.assertIn("'acme-branch-1'  in  /r0.results.items[]\n", str(ctx.exception))
        self.assertIn("--allow-field acme-branch-1", str(ctx.exception))
        self.assertIn("acme-branch-1", self.sanitize(body, allowed={"acme-branch-1"})[0]["items"][0])

    def test_numeric_identities_secrets_and_locations(self):
        s = Sanitizer()
        self.assertNotIn("4471023", s.log_text('user="4471023" group=4471023 sessionid=99'))
        self.assertIn("sessionid=99", s.log_text("sessionid=99"))
        clean = s.body("/x", ok({"psksecret": "abc", "api-key": 12345, "latitude": 48.85, "key": "ENC x", "latency": 5.5}))
        self.assertEqual(clean["results"], {"psksecret": "REDACTED", "api-key": 0, "latitude": 0, "key": "REDACTED", "latency": 5.5})

    def test_address_formats(self):
        s = Sanitizer()
        self.assertEqual(s.text("0.0.0.0 0.0.0.0"), "0.0.0.0 0.0.0.0")
        self.assertRegex(s.text("10.1.2.3 255.255.255.0"), r"^198\.18\.0\.\d+ 255\.255\.255\.0$")
        self.assertRegex(s.text("10.1.2.3/24"), r"^198\.18\.0\.\d+/24$")
        self.assertRegex(s.text("10.1.2.3-10.1.2.9"), r"^198\.18\.0\.\d+-198\.18\.0\.\d+$")


if __name__ == "__main__":
    unittest.main()
