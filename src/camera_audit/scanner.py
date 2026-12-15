"""Bounded Nmap inventory and camera candidate detection."""

from __future__ import annotations

import ipaddress
import re
import subprocess
import time
import xml.etree.ElementTree as ET

from . import local_network


CAMERA_WORDS = re.compile(r"(?:camera|cam|onvif|hikvision|dahua|axis|reolink|amcrest|uniview|vivotek)", re.I)
CAMERA_VENDORS = re.compile(r"(?:hikvision|dahua|axis|reolink|amcrest|uniview|vivotek|hanwha)", re.I)


RTSP_PORTS = (554, 8554, 10554)
# Vendor control ports that on their own suggest a camera or recorder.
CONTROL_PORTS = {34567: "XiongMai DVR", 37777: "Dahua"}
# Nmap often labels routers (80, 443) and Apple AirPlay (5000, 7000) as RTSP.
UNRELIABLE_RTSP_PORTS = (80, 443, 5000, 7000)
# Scanned explicitly: several of these are missing from Nmap's top 1,000.
CAMERA_PORTS = (80, 443, 2020, *RTSP_PORTS, 8000, 8080, 8899, *CONTROL_PORTS)


class ScanError(RuntimeError):
    pass


class ScanCancelled(ScanError):
    pass


def _run_nmap(args: list[str], timeout: int, cancel_event=None) -> str:
    command = ["nmap", *args]
    try:
        if cancel_event is None:
            result = subprocess.run(command, capture_output=True, text=True,
                                    timeout=timeout, check=False)
            returncode, output = result.returncode, result.stdout
        else:
            if cancel_event.is_set():
                raise ScanCancelled("Scan cancelled.")
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       text=True)
            deadline = time.monotonic() + timeout
            try:
                while True:
                    if cancel_event.is_set():
                        raise ScanCancelled("Scan cancelled.")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ScanError("Nmap timed out.")
                    try:
                        output, _ = process.communicate(timeout=min(0.3, remaining))
                        break
                    except subprocess.TimeoutExpired:
                        continue
            except (ScanCancelled, ScanError):
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    process.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                    process.communicate()
                raise
            returncode = process.returncode
    except FileNotFoundError as exc:
        raise ScanError("Nmap is not installed.") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScanError("Nmap timed out.") from exc
    if returncode != 0:
        # Nmap stderr may contain target names or other network data; do not echo it.
        raise ScanError(f"Nmap failed with exit code {returncode}.")
    return output


def parse_nmap(xml_text: str) -> list[dict]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ScanError("Could not parse Nmap XML output.") from exc
    hosts: list[dict] = []
    for node in root.findall("host"):
        status = node.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip, mac, vendor = None, None, None
        for address in node.findall("address"):
            if address.get("addrtype") == "ipv4":
                ip = address.get("addr")
            elif address.get("addrtype") == "mac":
                mac = address.get("addr")
                vendor = address.get("vendor")
        if not ip:
            continue
        name_node = node.find("hostnames/hostname")
        hostname = name_node.get("name") if name_node is not None else None
        ports = []
        for port in node.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            ports.append({
                "protocol": port.get("protocol"),
                "port": int(port.get("portid", "0")),
                "service": service.get("name") if service is not None else None,
                **({"tunnel": service.get("tunnel")} if service is not None and service.get("tunnel") else {}),
                "product": service.get("product") if service is not None else None,
                "version": service.get("version") if service is not None else None,
                "extrainfo": service.get("extrainfo") if service is not None else None,
                "cpes": [cpe.text for cpe in service.findall("cpe") if cpe.text] if service is not None else [],
            })
        hosts.append({"ip": ip, "hostname": hostname, "mac": mac,
                      "mac_vendor": vendor, "ports": ports})
    return hosts


def candidate_evidence(host: dict, onvif_url: str | None = None) -> list[str]:
    evidence = []
    if onvif_url:
        evidence.append("ONVIF WS-Discovery response")
    for port in host["ports"]:
        service = (port.get("service") or "").lower()
        product = " ".join(str(port.get(field) or "") for field in ("product", "extrainfo"))
        labelled = service == "rtsp" and port["port"] not in UNRELIABLE_RTSP_PORTS
        if labelled or port["port"] in RTSP_PORTS:
            evidence.append(f"RTSP indicator: TCP {port['port']}")
        elif port["port"] in CONTROL_PORTS:
            evidence.append(f"{CONTROL_PORTS[port['port']]} control port: TCP {port['port']}")
        elif CAMERA_WORDS.search(product):
            evidence.append(f"Camera-related service product: TCP {port['port']}")
    if CAMERA_WORDS.search(host.get("hostname") or ""):
        evidence.append("Camera-related hostname")
    if CAMERA_VENDORS.search(host.get("mac_vendor") or ""):
        evidence.append("Camera vendor in MAC address")
    return list(dict.fromkeys(evidence))


def _service_scan(port_args: list[str], live_ips: list[str], network, cancel_event) -> dict[str, dict]:
    # All addresses are obtained from Nmap XML and checked against the approved CIDR.
    args = ["-sT", "-sV", "--version-light", *port_args, "-T3", "-Pn", "-oX", "-", *live_ips]
    xml_text = _run_nmap(args, 1200, cancel_event) if cancel_event else _run_nmap(args, 1200)
    return {host["ip"]: host for host in parse_nmap(xml_text)
            if ipaddress.ip_address(host["ip"]) in network}


def scan(cidr: str, onvif_discovery=None, progress=None, cancel_event=None,
         quick: bool = False) -> list[dict]:
    network = ipaddress.ip_network(cidr, strict=True)
    if network.version != 4:
        raise ScanError("This version supports IPv4 CIDR scans only.")
    discovery_args = ["-sn", "-oX", "-", str(network)]
    discovery = parse_nmap(_run_nmap(discovery_args, 300, cancel_event) if cancel_event else
                           _run_nmap(discovery_args, 300))
    if progress:
        progress("Discovering ONVIF devices")
    if cancel_event and cancel_event.is_set():
        raise ScanCancelled("Scan cancelled.")
    found_onvif = onvif_discovery(network) if onvif_discovery else {}
    if cancel_event and cancel_event.is_set():
        raise ScanCancelled("Scan cancelled.")
    # A camera may ignore the ping sweep and still answer ONVIF.
    seen = {host["ip"] for host in discovery}
    discovery += [{"ip": ip, "hostname": None, "mac": None, "mac_vendor": None, "ports": []}
                  for ip in found_onvif if ip not in seen]
    live_ips = [host["ip"] for host in discovery if ipaddress.ip_address(host["ip"]) in network]
    if not live_ips:
        return []
    if progress:
        progress("Fingerprinting services")
    camera_ports = ["-p", ",".join(map(str, sorted(CAMERA_PORTS)))]
    if quick:
        service_hosts = _service_scan(camera_ports, live_ips, network, cancel_event)
    else:
        # Nmap ignores --top-ports when -p is given, so the two lists need two passes.
        service_hosts = _service_scan(["--top-ports", "1000"], live_ips, network, cancel_event)
        for ip, extra in _service_scan(camera_ports, live_ips, network, cancel_event).items():
            host = service_hosts.setdefault(ip, extra)
            known = {port["port"] for port in host["ports"]}
            host["ports"] = sorted(host["ports"] + [port for port in extra["ports"] if port["port"] not in known],
                                   key=lambda port: port["port"])
    neighbors = local_network.neighbor_table()
    output = []
    for discovered in discovery:
        ip = discovered["ip"]
        if ip not in live_ips:
            continue
        host = service_hosts.get(ip, discovered)
        host["mac"] = host.get("mac") or discovered.get("mac") or neighbors.get(ip)
        host["mac_vendor"] = host.get("mac_vendor") or discovered.get("mac_vendor")
        host["hostname"] = host.get("hostname") or discovered.get("hostname")
        onvif_result = found_onvif.get(ip)
        host["onvif_url"] = onvif_result.get("url") if isinstance(onvif_result, dict) else onvif_result
        host["onvif_uuid"] = onvif_result.get("uuid") if isinstance(onvif_result, dict) else None
        host["camera_evidence"] = candidate_evidence(host, host["onvif_url"])
        host["camera_candidate"] = bool(host["camera_evidence"])
        output.append(host)
    return sorted(output, key=lambda host: ipaddress.ip_address(host["ip"]))
