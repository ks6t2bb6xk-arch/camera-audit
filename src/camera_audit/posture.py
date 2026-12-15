"""Passive scan findings and opt-in checks on a single camera."""

from __future__ import annotations

import ipaddress

from . import rtsp_discovery, scanner, storage, watch


def _finding(severity: str, title: str, evidence: str) -> dict:
    return {"severity": severity, "title": title, "evidence": evidence}


def passive_findings(host: dict) -> list[dict]:
    tcp = [port for port in host["ports"] if port["protocol"] == "tcp"]

    def service(port: dict) -> str:
        return (port.get("service") or "").lower()

    findings = [
        _finding("high", "Telnet open", f"TCP {port['port']} was open in the scan.")
        for port in tcp if port["port"] == 23 or service(port) == "telnet"
    ]

    def https(port: dict) -> bool:
        name = service(port)
        return (name.startswith(("https", "ssl/http")) or (port["port"] == 443 and not name)
                or (name.startswith("http") and port.get("tunnel") == "ssl"))

    if not any(map(https, tcp)):
        findings.extend(
            _finding("medium", "HTTP open without observed HTTPS", f"TCP {port['port']} was open in the scan.")
            for port in tcp if (port["port"] == 80 and not service(port)) or service(port).startswith("http")
        )
    return findings


def _rtsp_findings(host: dict) -> list[dict]:
    tcp_host = {**host, "ports": [port for port in host["ports"] if port["protocol"] == "tcp"
                                 and port["port"] not in scanner.UNRELIABLE_RTSP_PORTS]}
    ports = watch._rtsp_ports(tcp_host)
    if not ports:
        return []
    return [_finding("high", "RTSP stream readable without password",
                     f"Unauthenticated DESCRIBE returned valid video SDP for {result.url}.")
            for result in rtsp_discovery.discover(host["ip"], ports) if result.status == "valid"]


def check(db, ip: str, *, offline: bool = False, displayed_scan: int | None = None) -> dict | None:
    """Return the updated host, or None when the operator declines the probes."""
    from . import device_identity

    address = str(ipaddress.IPv4Address(ip))
    scan_id, host = storage.authorized_candidate(db, address)
    if displayed_scan is not None and displayed_scan != scan_id:
        raise ValueError("The numbered device list changed. Select the camera again.")
    if not watch._yes(f"Run RTSP and ONVIF checks on {address} (a saved login is used if required)? [y/N] "):
        return None
    if storage.authorized_candidate(db, address)[0] != scan_id:
        raise ValueError("The latest scan changed. Run the check again.")

    findings = passive_findings(host) + _rtsp_findings(host)
    identity, unauthenticated = device_identity.read(db, scan_id, host, offline=offline)
    if unauthenticated:
        findings.append(_finding("low", "ONVIF device information exposed",
                                 "GetDeviceInformation answered without credentials."))
    updates = {"posture_findings": findings, **identity}
    return storage.save_host_check(db, scan_id, address, updates)


def detail_lines(host: dict) -> list[str]:
    lines = []
    findings = host.get("posture_findings")
    if findings is None:
        findings = passive_findings(host)
    for finding in findings:
        severity, title, evidence = (watch.clean(finding[key]) for key in ("severity", "title", "evidence"))
        lines.append(f"[{severity}] {title} — {evidence}")
    info = host.get("device_info")
    if info:
        fields = [f"{key.title()} {watch.clean(value)}" for key, value in info.items() if value]
        if fields:
            lines.append("ONVIF: " + ", ".join(fields))
    status = host.get("device_info_status")
    if status and status != "answered":
        lines.append(f"ONVIF device information: {watch.clean(status)}")
    if host.get("keyword_nvd_status"):
        lines.append(f"NVD keyword lookup: {watch.clean(host['keyword_nvd_status'])}")
    for match in host.get("keyword_matches", []):
        lines.append(f"{watch.clean(match['id'])} — keyword match, unconfirmed  {watch.clean(match['url'])}")
    return lines
