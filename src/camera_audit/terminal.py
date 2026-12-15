"""Interactive terminal interface: scan, pick a camera by number, watch."""

from __future__ import annotations

import ipaddress
import os
import sys
import threading
import time
from datetime import datetime, timezone

from . import audit_scan, cli, diff, exposure, local_network, onvif, outside, posture, preview, scanner, storage, watch
from .watch import clean


HELP = """  <number>   watch that camera
  i <number> details, posture and CVE matches
  c <number> check camera posture and ONVIF identity after approval
  e          list the default router's UPnP port mappings
  o          what the internet sees (your public IP, via Shodan InternetDB)
  d          compare the latest scan with the previous scan of its network
  s          quick scan (camera ports only)
  f          full scan (top 1,000 ports too; slower)
  s <CIDR>   scan another network (f <CIDR> for a full scan)
  a          show all devices / cameras only
  q          quit"""

STATUS = {"Ready": ("ready", "32"), "Authentication Required": ("needs password", "33"),
          "Discovery Required": ("not set up", "0"), "Unavailable": ("no stream port", "2")}


def _style(text: str, code: str) -> str:
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return text
    return f"\033[{code}m{text}\033[0m"


class _Progress:
    """Show the current scan step, with a spinner and elapsed time on a terminal."""

    def __init__(self):
        self.message = "Starting"
        self.started = time.monotonic()
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._spin, daemon=True) if sys.stdout.isatty() else None

    def __call__(self, message: str) -> None:
        self.message = message
        if self.thread is None:
            print(f"  {message}…", flush=True)

    def _spin(self) -> None:
        frames = "|/-\\"
        tick = 0
        while not self.done.wait(0.15):
            elapsed = int(time.monotonic() - self.started)
            print(f"\r\033[K  {frames[tick % 4]} {self.message}… {elapsed}s", end="", flush=True)
            tick += 1

    def __enter__(self):
        if self.thread:
            self.thread.start()
        return self

    def __exit__(self, *exc):
        self.done.set()
        if self.thread:
            self.thread.join()
            print("\r\033[K", end="", flush=True)


def _scan(db, raw_cidr: str | None, quick: bool) -> None:
    if raw_cidr:
        cidr, non_private = storage.validate_scope(raw_cidr, True)
    else:
        cidr, non_private = storage.validate_scope(str(local_network.detect().network), False)
    if not cli._confirm_scan(cidr, non_private, quick=quick):
        print("Scan cancelled.")
        return
    storage.add_scope(db, cidr, non_private)
    with _Progress() as progress:
        scan_id, report, _ = audit_scan.run_scan(db, cidr, progress=progress, quick=quick)
    cameras = sum(bool(host.get("camera_candidate")) for host in report["hosts"])
    print(f"Devices: {len(report['hosts'])}, camera candidates: {cameras}, "
          f"time: {int(time.monotonic() - progress.started)}s")
    diff.display(db, (scan_id, report), summary=True)


STALE_AFTER = 86400


def _seconds_since(created_at: str) -> float:
    return (datetime.now(timezone.utc) - datetime.fromisoformat(created_at)).total_seconds()


def _other_network(report: dict):
    """Return the current network if the saved scan was taken somewhere else."""
    try:
        current = local_network.detect().network
    except (ValueError, OSError):
        return None
    return None if current.overlaps(ipaddress.ip_network(report["cidr"])) else current


def _outdated(report: dict) -> str | None:
    """Say why a saved scan should not be presented as the current state."""
    current = _other_network(report)
    if current:
        return f"The saved scan is from {report['cidr']}; this computer is on {current} now."
    if _seconds_since(report["created_at"]) > STALE_AFTER:
        return f"The saved scan is from {_age(report['created_at'])}."
    return None


def _age(created_at: str) -> str:
    seconds = _seconds_since(created_at)
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= size:
            return f"{int(seconds // size)} {unit} ago"
    return "just now"


def _show(db, scan_id: int, report: dict, show_all: bool) -> list[dict]:
    hosts = [host for host in report["hosts"] if show_all or host.get("camera_candidate")]
    print(f"\n{_style('Camera Audit', '1')}  {report['cidr']}  ·  scanned {_age(report['created_at'])}")
    current = _other_network(report)
    if current:
        print(_style(f"! This computer is on {current} now, so these devices are probably unreachable. "
                     "Press 's' to scan.", "33"))
    if not hosts:
        print("No camera candidates. Press 'a' to see all devices, 'f' for a full scan.")
        return hosts
    print(_style(f"  {'#':>2}  {'Address':<15}  {'Vendor / name':<22}  {'Open ports':<20}  Status", "2"))
    volatile = False
    for number, host in enumerate(hosts, 1):
        name = clean(host.get("mac_vendor") or host.get("hostname") or "unknown")[:22]
        ports = ",".join(str(port["port"]) for port in host["ports"]) or "-"
        ports = ports if len(ports) <= 20 else ports[:19] + "…"
        label, color = "not a camera", "2"
        if host.get("camera_candidate"):
            label, color = STATUS[watch._status(host, scan_id, db)]
            if storage.host_identity(host, scan_id)[1] == "scan":
                label, volatile = label + " *", True
        findings = len(host.get("vulnerabilities") or [])
        if findings:
            label += f"  ({findings} CVE)"
        print(f"  {number:>2}  {clean(host['ip']):<15}  {name:<22}  {clean(ports):<20}  {_style(label, color)}")
    if volatile:
        print(_style("  * no MAC or ONVIF ID: a saved login is forgotten at the next scan", "2"))
    return hosts


def _details(host: dict) -> None:
    print(f"\n{clean(host['ip'])}  {clean(host.get('hostname') or '')}")
    for port in host["ports"]:
        product = " ".join(str(port.get(key) or "") for key in ("product", "version"))
        print(f"  {clean(port['port'])}/{clean(port['protocol'])}  {clean(port.get('service') or '?')}  {clean(product)}")
    for reason in host.get("camera_evidence") or []:
        print(f"  camera evidence: {clean(reason)}")
    for finding in host.get("vulnerabilities") or []:
        print(f"  {clean(finding['id'])}  possible impact, CVSS {clean(finding.get('score') or '?')}  {clean(finding['url'])}")
    for line in posture.detail_lines(host):
        print(f"  {line}")
    if host.get("nvd_status") in ("lookup_unavailable", "offline_unavailable", "stale_cache"):
        print(f"  NVD status: {host['nvd_status']}")


def _pick(hosts: list[dict], value: str) -> dict:
    if not value.isdecimal() or not 1 <= int(value) <= len(hosts):
        raise ValueError("No device with that number. Press '?' for help.")
    return hosts[int(value) - 1]


def _loop(db) -> int:
    show_all = False
    latest = storage.latest_scan(db)
    reason = "No saved scan yet." if latest is None else _outdated(latest[1])
    if reason:
        print(reason)
        try:
            _scan(db, None, True)
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled.")
        except (ValueError, OSError, scanner.ScanError) as exc:
            print(f"Error: {clean(exc)}\nTry: s <CIDR>")
    redraw = True
    hosts: list[dict] = []
    displayed_scan = None
    while True:
        latest = storage.latest_scan(db)
        if latest and (redraw or latest[0] != displayed_scan):
            hosts = _show(db, *latest, show_all)
            displayed_scan = latest[0]
        redraw = False
        try:
            words = input("\nnumber, s, f, a, i, c, e, o, d, q, ? > ").split()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not words:
            redraw = True
            continue
        command, rest = words[0].lower(), words[1:]
        try:
            if command == "q":
                return 0
            elif command == "a":
                show_all, redraw = not show_all, True
            elif command in ("s", "f"):
                _scan(db, rest[0] if rest else None, command == "s")
                redraw = True
            elif command == "i" and rest:
                _details(_pick(hosts, rest[0]))
            elif command == "c" and rest:
                updated = posture.check(db, _pick(hosts, rest[0])["ip"], displayed_scan=displayed_scan)
                if updated is None:
                    print("Check cancelled.")
                else:
                    _details(updated)
                    redraw = True
            elif command == "e":
                exposure.display(db)
            elif command == "o":
                outside.display()
            elif command == "d":
                diff.display(db)
            elif command.isdecimal():
                host = _pick(hosts, command)
                if not host.get("camera_candidate"):
                    raise ValueError("That device is not a camera candidate.")
                watch.watch_camera(db, host["ip"], watch.ConsoleInteraction())
                redraw = True
            else:
                print(HELP)
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled.")
        except (ValueError, OSError, scanner.ScanError, onvif.OnvifError, preview.PreviewError) as exc:
            print(f"Error: {clean(exc)}")


def run() -> int:
    try:
        with storage.database() as db:
            return _loop(db)
    except KeyboardInterrupt:
        print()
        return 0
