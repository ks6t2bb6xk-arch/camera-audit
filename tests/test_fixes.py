from __future__ import annotations

import ipaddress
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import requests

from camera_audit import local_network, nvd, onvif, preview, rtsp_discovery, scanner, storage, terminal, watch


IP = "192.168.1.20"


def nmap_xml(*ports):
    body = "".join(f'<port protocol="tcp" portid="{port}"><state state="open"/></port>' for port in ports)
    return (f'<nmaprun><host><status state="up"/><address addr="{IP}" addrtype="ipv4"/>'
            f'<ports>{body}</ports></host></nmaprun>')


class PortTests(unittest.TestCase):
    def test_full_scan_merges_camera_ports_missing_from_top_1000(self):
        results = [nmap_xml(), nmap_xml(80), nmap_xml(80, 8554)]
        with patch.object(scanner, "_run_nmap", side_effect=results) as run:
            host = scanner.scan("192.168.1.0/24")[0]
        self.assertEqual([port["port"] for port in host["ports"]], [80, 8554])
        self.assertTrue(host["camera_candidate"])
        self.assertIn("8554", run.call_args_list[2].args[0][run.call_args_list[2].args[0].index("-p") + 1])

    def test_quick_scan_uses_one_camera_port_pass(self):
        with patch.object(scanner, "_run_nmap", side_effect=[nmap_xml(), nmap_xml(37777)]) as run:
            host = scanner.scan("192.168.1.0/24", quick=True)[0]
        self.assertTrue(host["camera_candidate"])
        self.assertNotIn("--top-ports", run.call_args_list[1].args[0])


class AuthenticationTests(unittest.TestCase):
    def test_soap_not_authorized_fault_asks_for_credentials(self):
        for status in (200, 400, 500):
            response = requests.Response()
            response.status_code = status
            response._content = (b"<Envelope><Body><Fault><Code><Subcode><Value>ter:NotAuthorized</Value>"
                                 b"</Subcode></Code></Fault></Body></Envelope>")
            with self.subTest(status=status), patch.object(onvif.requests, "post", return_value=response):
                with self.assertRaises(onvif.OnvifAuthRequired):
                    onvif.list_profiles(f"http://{IP}/onvif", IP, None, None)

    def test_other_soap_fault_is_not_treated_as_authentication(self):
        response = requests.Response()
        response.status_code = 400
        response._content = b"<Envelope><Fault><Reason>Action not supported</Reason></Fault></Envelope>"
        with patch.object(onvif.requests, "post", return_value=response):
            with self.assertRaises(onvif.OnvifError) as caught:
                onvif.list_profiles(f"http://{IP}/onvif", IP, None, None)
        self.assertNotIsInstance(caught.exception, onvif.OnvifAuthRequired)

    def test_digest_challenge_wins_over_basic_in_either_order(self):
        digest, basic = 'Digest realm="a", nonce="b"', 'Basic realm="a"'
        for first, second in ((digest, basic), (basic, digest)):
            chunks = [(f"RTSP/1.0 401 Unauthorized\r\nWWW-Authenticate: {first}\r\n"
                       f"WWW-Authenticate: {second}\r\n\r\n").encode(), b""]
            sock = type("Sock", (), {"settimeout": lambda self, _: None,
                                     "recv": lambda self, _: chunks.pop(0)})()
            response = rtsp_discovery._read_response(sock, time.monotonic() + 2, False)
            self.assertEqual(response.headers["www-authenticate"], digest)


class StateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"CAMERA_AUDIT_DATA_DIR": self.temp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_legacy_approval_moves_to_the_single_record(self):
        with storage.database() as db:
            db.execute("""CREATE TABLE cameras (ip TEXT PRIMARY KEY, approved_at TEXT NOT NULL, rtsp_url TEXT,
                          onvif_url TEXT, username TEXT, device_key TEXT, identity_aux TEXT,
                          approval_scan_id INTEGER, rtsp_url_secret INTEGER NOT NULL DEFAULT 0)""")
            db.execute("INSERT INTO cameras VALUES (?, '2026-01-01', ?, NULL, 'admin', 'mac:AA', NULL, 1, 0)",
                       (IP, f"rtsp://{IP}/live"))
        with storage.database() as db:
            record = storage.get_connection(db, "mac:AA")
            self.assertEqual((record["approved_ip"], record["rtsp_url"], record["username"]),
                             (IP, f"rtsp://{IP}/live", "admin"))
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name = 'cameras'").fetchone())

    def test_terminal_lists_cameras_and_strips_control_characters(self):
        host = {"ip": IP, "mac": None, "mac_vendor": "Bad\x1b[2J", "hostname": None, "camera_candidate": True,
                "ports": [{"port": 554, "protocol": "tcp", "service": "rtsp"}]}
        with storage.database() as db:
            storage.add_scope(db, "192.168.1.0/24", False)
            storage.save_scan(db, {"created_at": storage.utc_now(), "cidr": "192.168.1.0/24", "hosts": [host]})
        here = local_network.LocalNetwork("en0", ipaddress.ip_address("192.168.1.5"),
                                          ipaddress.ip_network("192.168.1.0/24"))
        with patch("builtins.input", side_effect=["9", "q"]), patch("builtins.print") as output, \
             patch.object(local_network, "detect", return_value=here):
            self.assertEqual(terminal.run(), 0)
        text = "\n".join(str(call.args[0]) for call in output.call_args_list if call.args)
        self.assertIn(IP, text)
        self.assertIn("No device with that number", text)
        self.assertNotIn("\x1b[2J", text)


class FollowUpTests(unittest.TestCase):
    def test_neighbor_table_pads_macos_addresses_and_skips_broadcast(self):
        output = ("? (192.168.1.20) at a:b:c:d:e:f on en0 ifscope [ethernet]\n"
                  "? (192.168.1.21) at (incomplete) on en0\n"
                  "? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0\n")
        with patch.object(local_network, "_run", return_value=output):
            self.assertEqual(local_network.neighbor_table(), {IP: "0A:0B:0C:0D:0E:0F"})

    def test_onvif_only_device_is_scanned_and_gets_a_mac(self):
        empty = "<nmaprun/>"
        with patch.object(scanner, "_run_nmap", side_effect=[empty, nmap_xml(554)]), \
             patch.object(local_network, "neighbor_table", return_value={IP: "0A:0B:0C:0D:0E:0F"}):
            hosts = scanner.scan("192.168.1.0/24", lambda _: {IP: {"url": f"http://{IP}/o", "uuid": None}},
                                 quick=True)
        self.assertEqual([(host["ip"], host["mac"]) for host in hosts], [(IP, "0A:0B:0C:0D:0E:0F")])

    def test_airplay_and_router_rtsp_labels_are_not_camera_evidence(self):
        for number, expected in ((80, False), (7000, False), (554, True), (10554, True)):
            host = {"ports": [{"port": number, "service": "rtsp"}], "hostname": None, "mac_vendor": None}
            self.assertEqual(bool(scanner.candidate_evidence(host)), expected, number)

    def test_failed_nvd_lookup_stays_visible(self):
        class Client:
            def lookup(self, cpe):
                return [], "lookup_unavailable" if "one" in cpe else "live", None
        host = {"ip": IP, "ports": [{"port": 80, "cpes": ["cpe:/a:v:one:1"]},
                                    {"port": 81, "cpes": ["cpe:/a:v:two:1"]}]}
        nvd.enrich_hosts([host], Client())
        self.assertEqual(host["nvd_status"], "lookup_unavailable")

    def test_preview_failure_names_the_cause_without_the_password(self):
        secret = RuntimeError("rtsp://admin:hunter2@x")
        denied = type("HTTPUnauthorizedError", (Exception,), {})("hunter2")
        with patch.object(preview, "_reachable", return_value=False):
            self.assertIsInstance(preview._failure(secret, IP, 554), preview.PreviewUnreachable)
        with patch.object(preview, "_reachable", return_value=True):
            self.assertIsInstance(preview._failure(denied, IP, 554), preview.PreviewAuthError)
            self.assertNotIn("hunter2", str(preview._failure(secret, IP, 554)))


class StaleScanTests(unittest.TestCase):
    def outdated(self, cidr, age):
        here = local_network.LocalNetwork("en0", ipaddress.ip_address("192.168.1.5"),
                                          ipaddress.ip_network("192.168.1.0/24"))
        created = (datetime.now(timezone.utc) - age).isoformat()
        with patch.object(local_network, "detect", return_value=here):
            return terminal._outdated({"cidr": cidr, "created_at": created})

    def test_only_a_recent_scan_of_this_network_is_current(self):
        self.assertIsNone(self.outdated("192.168.1.0/24", timedelta(hours=2)))
        self.assertIn("day", self.outdated("192.168.1.0/24", timedelta(days=2)).replace(" d ago", " day"))
        self.assertIn("192.168.0.0/24", self.outdated("192.168.0.0/24", timedelta(minutes=1)))


class SavedLoginTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"CAMERA_AUDIT_DATA_DIR": self.temp.name})
        self.env.start()
        self.db = storage.database()

    def tearDown(self):
        self.db.close()
        self.env.stop()
        self.temp.cleanup()

    def test_onvif_login_survives_when_mac_becomes_known(self):
        host = {"ip": IP, "mac": None, "onvif_uuid": "u1"}
        record = watch._fresh_record(host, 1, self.db)
        record.update(username="admin", approved_ip=IP)
        storage.save_connection(self.db, record)
        again = watch._fresh_record({**host, "mac": "0A:0B:0C:0D:0E:0F"}, 2, self.db)
        self.assertEqual((again["username"], again["device_key"]), ("admin", "onvif:u1"))
        moved = watch._fresh_record({**host, "ip": "192.168.1.99", "mac": "0A:0B:0C:0D:0E:0F"}, 3, self.db)
        self.assertIsNone(moved["username"])

    def test_unreachable_camera_does_not_ask_for_credentials(self):
        storage.add_scope(self.db, "192.168.1.0/24", False)
        host = {"ip": IP, "mac": None, "camera_candidate": True, "ports": []}
        scan_id = storage.save_scan(self.db, {"created_at": storage.utc_now(), "cidr": "192.168.1.0/24",
                                              "hosts": [host]})
        record = watch._fresh_record(host, scan_id, self.db)
        record.update(approved_ip=IP, rtsp_url=f"rtsp://{IP}:554/live")
        storage.save_connection(self.db, record)
        with patch("builtins.input", side_effect=["y"]), patch("builtins.print"), \
             patch.object(preview, "play", side_effect=preview.PreviewUnreachable("unreachable")):
            self.assertEqual(watch.watch_camera(self.db, IP, watch.ConsoleInteraction()), 1)
        self.assertEqual(storage.get_connection(self.db, record["device_key"])["rtsp_url"], record["rtsp_url"])


if __name__ == "__main__":
    unittest.main()
