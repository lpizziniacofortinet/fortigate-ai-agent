"""
Request paths, payloads and response shapes of the live FortiOS REST API.

Paths and parameters follow Fortinet's `fortinet.fortios` Ansible collection
(fortios_monitor, fortios_monitor_fact, fortios_log_fact). Response shapes follow
the monitor API output captured in prometheus-community/fortigate_exporter test data.
They have not been recorded from a lab unit (see Issue #8).
"""

import unittest
from unittest.mock import patch

from fortigate_client import FortiGateClient


def ok(results):
    return {"status": "success", "results": results}


class FakeFortiGate:
    """Routes _get/_get_raw/_post by path; unknown paths fail like a 404."""

    def __init__(self, get=None, post_error_for=()):
        self.get = get or {}
        self.post_error_for = post_error_for
        self.gets = []
        self.posts = []

    def install(self, test):
        def fake_get(_self, path, params=None):
            self.gets.append((path, params))
            if path not in self.get:
                raise ConnectionError(f"404 {path}")
            return self.get[path]

        def fake_post(_self, path, json_data, params=None):
            self.posts.append((path, json_data))
            if json_data.get("index") in self.post_error_for:
                raise ConnectionError("500")
            return {"status": "success"}

        for name, fn in (("_get", fake_get), ("_get_raw", fake_get), ("_post", fake_post)):
            p = patch.object(FortiGateClient, name, fn)
            p.start()
            test.addCleanup(p.stop)
        return self


def live_client():
    return FortiGateClient("192.0.2.1", "tok", enable_write_actions=True, backup_before_write=False)


class TestWriteRequests(unittest.TestCase):
    def test_quarantine_uses_add_users_with_ip_list(self):
        fgt = FakeFortiGate().install(self)
        live_client().quarantine_ip_address("198.51.100.9", 600)
        self.assertEqual(
            fgt.posts, [("/monitor/user/banned/add_users", {"ip_addresses": ["198.51.100.9"], "expiry": 600})]
        )

    def test_ssl_vpn_disconnect_deletes_only_that_users_sessions(self):
        fgt = FakeFortiGate({"/monitor/vpn/ssl": ok([
            {"index": 10, "user_name": "alice"}, {"index": 20, "user_name": "bob"}, {"index": 30, "user_name": "alice"},
        ])}).install(self)
        res = live_client().disconnect_ssl_vpn_user("alice")
        self.assertEqual(res["status"], "success")
        self.assertEqual(fgt.posts, [
            ("/monitor/vpn/ssl/delete", {"type": "websession", "index": 10}),
            ("/monitor/vpn/ssl/delete", {"type": "websession", "index": 30}),
        ])

    def test_ssl_vpn_disconnect_reports_missing_and_partial(self):
        fgt = FakeFortiGate({"/monitor/vpn/ssl": ok([
            {"index": 10, "user_name": "alice"}, {"index": 30, "user_name": "alice"},
        ])}, post_error_for=(30,)).install(self)
        self.assertEqual(live_client().disconnect_ssl_vpn_user("nobody")["status"], "not_found")
        self.assertEqual(fgt.posts, [])
        res = live_client().disconnect_ssl_vpn_user("alice")
        self.assertEqual((res["status"], res["disconnected_sessions"]), ("partial", [10]))


class TestHaStatus(unittest.TestCase):
    def _status(self, mode, checksums):
        get = {}
        if mode:
            get["/cmdb/system/ha"] = ok({"mode": mode})
        if checksums is not None:
            get["/monitor/system/ha-checksums"] = ok(
                [{"serial_no": f"S{i}", "checksum": {"all": c}} for i, c in enumerate(checksums)]
            )
        FakeFortiGate(get).install(self)
        res = live_client().get_ha_status()
        return res["status"], res["results"]["mode"], res["results"]["sync_status"]

    def test_in_sync(self):
        self.assertEqual(self._status("a-p", ["x", "x"]), ("success", "a-p", "in-sync"))

    def test_out_of_sync(self):
        self.assertEqual(self._status("a-p", ["x", "y"]), ("success", "a-p", "out-of-sync"))

    def test_peer_missing(self):
        self.assertEqual(self._status("a-p", ["x"]), ("success", "a-p", "peer-missing"))

    def test_standalone_requires_explicit_config(self):
        self.assertEqual(self._status("standalone", None), ("success", "standalone", "standalone"))

    def test_failure_is_unknown_not_standalone(self):
        self.assertEqual(self._status(None, None), ("error", "unknown", "unknown"))
        self.assertEqual(self._status("a-p", None), ("error", "a-p", "unknown"))


class TestLicenseStatus(unittest.TestCase):
    def test_licence_states_are_normalized(self):
        FakeFortiGate({"/monitor/license/status": ok({
            "antivirus": {"status": "licensed", "expires": 1}, "ips": {"status": "no_license"},
            "web_filtering": {"status": "expired"},
        })}).install(self)
        res = live_client().get_fortiguard_status()["results"]
        self.assertEqual([res[k]["status"] for k in ("antivirus", "ips", "web_filter")], ["valid", "no_license", "expired"])


class TestLogs(unittest.TestCase):
    def test_event_logs_merge_categories_newest_first(self):
        fgt = FakeFortiGate({
            "/log/memory/event/system": ok([{"date": "2026-12-01", "time": "10:00:00", "msg": "old"}]),
            "/log/memory/event/vpn": ok([{"date": "2026-12-02", "time": "09:00:00", "msg": "new"}]),
        }).install(self)
        res = live_client().get_system_logs(limit=5)
        self.assertEqual([r["msg"] for r in res["results"]], ["new", "old"])
        self.assertEqual(fgt.gets[0], ("/log/memory/event/system", {"rows": 5}))
        self.assertIn(("/log/memory/event/vpn", {"rows": 5, "filter": "subtype==vpn"}), fgt.gets)

    def test_event_logs_take_one_request_when_the_path_is_not_a_filter(self):
        entries = [{"time": "10:00:01", "subtype": "system"}, {"time": "10:00:00", "subtype": "wireless"}]
        fgt = FakeFortiGate({"/log/memory/event/system": ok(entries)}).install(self)
        self.assertEqual(live_client().get_system_logs(limit=5)["results"], entries)
        self.assertEqual(len(fgt.gets), 1)

    def test_one_subtype_never_returns_another(self):
        every_event = ok([{"subtype": "system", "msg": "a"}, {"subtype": "vpn", "msg": "b"}])
        FakeFortiGate({"/log/memory/event/vpn": every_event, "/log/memory/traffic/forward": ok([{"subtype": "local"}])}).install(self)
        self.assertEqual([e["msg"] for e in live_client().get_system_logs("vpn")["results"]], ["b"])
        self.assertEqual(live_client().get_system_logs("traffic")["results"], [])

    def test_interfaces_include_aggregates_and_vlans(self):
        fgt = FakeFortiGate({"/monitor/system/interface": ok({})}).install(self)
        live_client().get_interfaces()
        self.assertEqual(fgt.gets, [("/monitor/system/interface", {"include_vlan": "true", "include_aggregate": "true"})])

    def test_empty_memory_falls_back_to_disk(self):
        FakeFortiGate({
            "/log/memory/traffic/forward": ok([]), "/log/disk/traffic/forward": ok([{"date": "2026-12-01"}]),
        }).install(self)
        self.assertEqual(live_client().get_system_logs("traffic")["source"], "disk")

    def test_raw_security_logs_are_parsed(self):
        FakeFortiGate({"/log/memory/virus/raw": 'date=2026-12-01 time=10:00:00 msg="File is infected"\n'}).install(self)
        self.assertEqual(live_client().get_system_logs("security")["results"][0]["msg"], "File is infected")

    def test_failure_is_error_and_gives_up_early(self):
        fgt = FakeFortiGate().install(self)
        self.assertEqual(live_client().get_system_logs()["status"], "error")
        self.assertEqual(len(fgt.gets), 2)

    def test_unsupported_type_is_rejected(self):
        self.assertEqual(live_client().get_system_logs("../../cmdb")["status"], "error")


if __name__ == "__main__":
    unittest.main()
