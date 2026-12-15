from __future__ import annotations

import os
import tempfile
import time
import unittest
from unittest.mock import patch

import requests

from camera_audit import onvif, rtsp_discovery, scanner, storage, terminal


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
        with patch("builtins.input", side_effect=["9", "q"]), patch("builtins.print") as output:
            self.assertEqual(terminal.run(), 0)
        text = "\n".join(str(call.args[0]) for call in output.call_args_list if call.args)
        self.assertIn(IP, text)
        self.assertIn("No device with that number", text)
        self.assertNotIn("\x1b[2J", text)


if __name__ == "__main__":
    unittest.main()
