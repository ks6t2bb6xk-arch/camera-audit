from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch

import requests

from camera_audit import audit_scan, cli, diff, exposure, local_network, nvd, onvif
from camera_audit import posture, preview, rtsp_discovery, storage, terminal, watch


IP = "192.168.1.20"
GATEWAY = "192.168.1.1"
CIDR = "192.168.1.0/24"
ENDPOINT = f"http://{IP}/onvif/device_service"
SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1"


class Response(io.BytesIO):
    def __init__(self, content, status=200):
        super().__init__(content.encode())
        self.status = status
        self.length = len(self.getvalue())


def description(control):
    return Response(f"<root><service><serviceType>{SERVICE}</serviceType>"
                    f"<controlURL>{control}</controlURL></service></root>")


class ExposureTests(unittest.TestCase):
    def test_gateway_lookup(self):
        for platform, output in (("darwin", f"   gateway: {GATEWAY}\n"),
                                 ("linux", f"default via {GATEWAY} dev eth0\n")):
            with self.subTest(platform=platform), patch.object(local_network.sys, "platform", platform), \
                 patch.object(local_network, "_run", return_value=output):
                self.assertEqual(str(local_network.default_gateway()), GATEWAY)

    def test_ssdp_rejects_other_sources_and_unsafe_locations(self):
        def reply(url, source):
            return f"HTTP/1.1 200 OK\r\nLOCATION: {url}\r\n\r\n".encode(), (source, 1900)

        valid = f"http://{GATEWAY}/igd.xml"
        with patch.object(exposure.socket, "socket") as socket:
            sock = socket.return_value.__enter__.return_value
            sock.recvfrom.side_effect = [
                reply(valid, IP), reply(f"http://{GATEWAY}@{IP}/igd.xml", GATEWAY),
                reply(f"https://{GATEWAY}/igd.xml", GATEWAY), reply(valid, GATEWAY),
            ]
            self.assertEqual(exposure._location(GATEWAY), valid)
        self.assertIn(b"M-SEARCH", sock.sendto.call_args.args[0])

    def test_off_gateway_control_url_is_never_fetched(self):
        for control in (f"http://{IP}/control", f"//{IP}/control", f"http://user@{GATEWAY}/control"):
            with self.subTest(control=control), \
                 patch.object(local_network, "default_gateway", return_value=GATEWAY), \
                 patch.object(exposure, "_location", return_value=f"http://{GATEWAY}/igd.xml"), \
                 patch.object(exposure.http.client, "HTTPConnection") as http:
                conn = http.return_value
                conn.getresponse.return_value = description(control)
                self.assertIn("unknown", exposure.inspect({IP}).status)
                conn.request.assert_called_once_with("GET", "/igd.xml", body=None,
                                                     headers={"Accept-Encoding": "identity"})

    def test_only_read_only_soap_actions_and_mapping_marked(self):
        mapping = "".join(f"<{key}>{value}</{key}>" for key, value in zip(
            exposure.FIELDS, ("554", "TCP", "554", IP, "1", "", "Camera")))
        with patch.object(local_network, "default_gateway", return_value=GATEWAY), \
             patch.object(exposure, "_location", return_value=f"http://{GATEWAY}/igd.xml"), \
             patch.object(exposure.http.client, "HTTPConnection") as http:
            conn = http.return_value
            conn.getresponse.side_effect = [
                description("/control"),
                Response("<GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.1"
                         "</NewExternalIPAddress></GetExternalIPAddressResponse>"),
                Response(f"<GetGenericPortMappingEntryResponse>{mapping}</GetGenericPortMappingEntryResponse>"),
                Response("<Fault><detail><errorCode>713</errorCode></detail></Fault>", 500),
            ]
            result = exposure.inspect({IP})
        self.assertEqual(result.external_ip, "203.0.113.1")
        self.assertTrue(result.mappings[0]["camera_candidate"])
        calls = conn.request.call_args_list[1:]
        self.assertEqual([call.kwargs["headers"]["SOAPAction"] for call in calls],
                         [f'"{SERVICE}#{action}"' for action in
                          ("GetExternalIPAddress", "GetGenericPortMappingEntry", "GetGenericPortMappingEntry")])
        self.assertIn(b"<NewPortMappingIndex>0", calls[1].kwargs["body"])
        self.assertIn(b"<NewPortMappingIndex>1", calls[2].kwargs["body"])

    def test_redirect_is_rejected_and_manual_forwards_always_mentioned(self):
        with patch.object(exposure.http.client, "HTTPConnection") as http:
            http.return_value.getresponse.return_value = Response("", 302)
            with self.assertRaises(ValueError):
                exposure._xml(f"http://{GATEWAY}/igd", GATEWAY)
            http.return_value.request.assert_called_once()
        with patch.object(storage, "latest_scan", return_value=None), \
             patch.object(local_network, "default_gateway", return_value=GATEWAY), \
             patch.object(exposure, "_location", return_value=None), contextlib.redirect_stdout(io.StringIO()) as out:
            exposure.display(None)
        self.assertIn("No UPnP answer", out.getvalue())
        self.assertIn("Exposure unknown", out.getvalue())
        self.assertIn("Manual router forwards are not visible", out.getvalue())

    def test_description_size_limit(self):
        with patch.object(exposure.http.client, "HTTPConnection") as http:
            response = Response("x" * (exposure.MAX_XML + 1))
            response.length = None
            http.return_value.getresponse.return_value = response
            with self.assertRaisesRegex(ValueError, "size limit"):
                exposure._xml(f"http://{GATEWAY}/igd", GATEWAY)


def port(number, service=None):
    return {"port": number, "protocol": "tcp", "service": service}


def report(hosts, profile=audit_scan.QUICK_PROFILE, cidr=CIDR):
    return {"hosts": hosts, "scan_profile": profile, "cidr": cidr, "created_at": storage.utc_now()}


class CameraCheckTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"CAMERA_AUDIT_DATA_DIR": temp.name})
        env.start()
        self.addCleanup(env.stop)
        self.db = storage.database()
        self.addCleanup(self.db.close)
        storage.add_scope(self.db, CIDR, False)
        self.host = {"ip": IP, "camera_candidate": True, "onvif_url": ENDPOINT, "ports": [port(554)]}
        self.scan_id = storage.save_scan(self.db, report([self.host]))

    def save_login(self, approved_ip):
        record = watch._fresh_record(self.host, self.scan_id, self.db)
        record.update(username="operator", approved_ip=approved_ip)
        storage.save_connection(self.db, record)

    def test_passive_findings_use_only_scan_data(self):
        host = {"ports": [port(23, "telnet"), port(8080, "http-proxy")]}
        self.assertEqual([item["severity"] for item in posture.passive_findings(host)], ["high", "medium"])
        host["ports"].append({**port(8443, "http"), "tunnel": "ssl"})
        self.assertEqual([item["title"] for item in posture.passive_findings(host)], ["Telnet open"])

    def test_declined_check_never_probes_or_reads_password(self):
        self.save_login(IP)
        with patch("builtins.input", return_value=""), patch.object(rtsp_discovery, "discover") as rtsp, \
             patch.object(onvif, "get_device_information") as get_info, patch.object(preview, "load_password") as load:
            self.assertIsNone(posture.check(self.db, IP))
        rtsp.assert_not_called()
        get_info.assert_not_called()
        load.assert_not_called()

    def test_no_saved_credentials_without_matching_ip_approval(self):
        self.save_login("192.168.1.21")
        with patch("builtins.input", return_value="y"), patch.object(rtsp_discovery, "discover", return_value=[]), \
             patch.object(onvif, "get_device_information", side_effect=onvif.OnvifAuthRequired) as get_info, \
             patch.object(preview, "load_password") as load:
            host = posture.check(self.db, IP, offline=True)
        get_info.assert_called_once_with(ENDPOINT, IP)
        load.assert_not_called()
        self.assertEqual(host["device_info_status"], "authentication required")

    def test_approved_check_persists_identity_and_separates_keyword_matches(self):
        self.save_login(IP)
        info = {"manufacturer": "Acme", "model": "VC-20", "firmware": "3.1"}
        sdp = rtsp_discovery.ProbeResult(f"rtsp://{IP}:554/live", "valid", "Valid video SDP")
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"vulnerabilities": [{"cve": {"id": "CVE-2026-1234"}}]}'
        with patch("builtins.input", return_value="y"), \
             patch.object(rtsp_discovery, "discover", return_value=[sdp]) as rtsp, \
             patch.object(onvif, "get_device_information", side_effect=[onvif.OnvifAuthRequired, info]) as get_info, \
             patch.object(preview, "load_password", return_value="saved-password"), \
             patch.object(nvd.requests, "get", return_value=response) as get, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["check", IP]), 0)
        rtsp.assert_called_once_with(IP, [554])
        self.assertEqual([call.args for call in get_info.call_args_list],
                         [(ENDPOINT, IP), (ENDPOINT, IP, "operator", "saved-password")])
        self.assertEqual(get.call_args.kwargs["params"], {"keywordSearch": "Acme VC-20", "resultsPerPage": 2000})
        host = storage.latest_scan(self.db)[1]["hosts"][0]
        self.assertEqual(host["device_info"], info)
        self.assertEqual(host["keyword_matches"][0]["status"], "keyword match, unconfirmed")
        self.assertFalse(host.get("vulnerabilities"))
        self.assertEqual(len(host["posture_findings"]), 1)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            terminal._details(host)
        self.assertIn("Firmware 3.1", out.getvalue())
        self.assertIn("keyword match, unconfirmed", out.getvalue())
        with patch.object(nvd.requests, "get") as get:
            cached, status, _ = nvd.NVDClient(self.db, offline=True).lookup_keywords("Acme", "VC-20")
        self.assertEqual((cached[0]["id"], status), ("CVE-2026-1234", "cache"))
        get.assert_not_called()

    def test_unauthenticated_onvif_reports_exposure_and_skips_generic_identity(self):
        info = {"manufacturer": "OEM", "model": "IP Camera", "firmware": "1\x1b.0"}
        with patch("builtins.input", return_value="y"), patch.object(rtsp_discovery, "discover", return_value=[]), \
             patch.object(onvif, "get_device_information", return_value=info), patch.object(nvd.requests, "get") as get:
            host = posture.check(self.db, IP)
        get.assert_not_called()
        lines = "\n".join(posture.detail_lines(host))
        self.assertIn("ONVIF device information exposed", lines)
        self.assertNotIn("\x1b", lines)

    def test_onvif_requires_same_ip_and_drops_serial(self):
        response = requests.Response()
        response.status_code = 200
        response._content = (b"<GetDeviceInformationResponse><Manufacturer>Acme</Manufacturer><Model>VC-20</Model>"
                             b"<FirmwareVersion>1</FirmwareVersion><SerialNumber>secret</SerialNumber>"
                             b"</GetDeviceInformationResponse>")
        with patch.object(onvif.requests.Session, "post", return_value=response) as post:
            self.assertEqual(onvif.get_device_information(ENDPOINT, IP),
                             {"manufacturer": "Acme", "model": "VC-20", "firmware": "1"})
            self.assertIsNone(post.call_args.kwargs["auth"])
            self.assertFalse(post.call_args.kwargs["allow_redirects"])
            with self.assertRaises(ValueError):
                onvif.get_device_information(f"http://{GATEWAY}/onvif", IP)
            post.assert_called_once()


class DiffTests(unittest.TestCase):
    def test_full_to_quick_compares_only_common_ports_in_both_directions(self):
        full = report([{"ip": IP, "ports": [port(22), port(80)]}], audit_scan.SCAN_PROFILE)
        quick = report([{"ip": IP, "ports": [port(554)]}])
        forward = diff.compare(full, quick)
        self.assertEqual(forward.closed, [(IP, 80, "tcp")])
        self.assertEqual(forward.opened, [(IP, 554, "tcp")])
        backward = diff.compare(quick, full)
        self.assertEqual(backward.opened, [(IP, 80, "tcp")])
        self.assertEqual(backward.closed, [(IP, 554, "tcp")])

    def test_mac_move_and_ip_reuse(self):
        moved = "192.168.1.21"
        old = report([{"ip": IP, "mac": "AA:00:00:00:00:01", "ports": [port(80)]},
                      {"ip": "192.168.1.22", "ports": []}])
        new = report([{"ip": IP, "mac": "AA:00:00:00:00:02", "ports": []},
                      {"ip": moved, "mac": "aa:00:00:00:00:01", "ports": [port(554)]}])
        changes = diff.compare(old, new)
        self.assertEqual(changes.new, [IP])
        self.assertEqual(changes.gone, ["192.168.1.22"])
        self.assertEqual(changes.opened, [(moved, 554, "tcp")])
        self.assertEqual(changes.closed, [(moved, 80, "tcp")])

    def test_diff_cli_skips_interleaved_cidr(self):
        with tempfile.TemporaryDirectory() as data, patch.dict(os.environ, {"CAMERA_AUDIT_DATA_DIR": data}), \
             contextlib.redirect_stdout(io.StringIO()) as out, contextlib.closing(storage.database()) as db:
            storage.save_scan(db, report([{"ip": IP, "ports": [port(80)]}]))
            storage.save_scan(db, report([], cidr="192.168.2.0/24"))
            storage.save_scan(db, report([{"ip": IP, "ports": [port(554)]}]))
            self.assertEqual(cli.main(["diff"]), 0)
        self.assertIn("0 new devices, 0 gone, ports opened 1, closed 1", out.getvalue())
