"""Compare saved scans of the same network."""

from __future__ import annotations

from dataclasses import dataclass

from . import audit_scan, scanner, storage, watch


@dataclass
class Changes:
    new: list[str]
    gone: list[str]
    opened: list[tuple[str, int, str]]
    closed: list[tuple[str, int, str]]
    ports_compared: bool


def _match(previous: list[dict], current: list[dict]):
    old_by_ip = {host["ip"]: host for host in previous}
    old_by_mac = {host["mac"].upper(): host for host in previous if host.get("mac")}
    pairs = []
    unmatched = []
    # Match stable identities first so a reused IP cannot claim a device that moved.
    for host in current:
        old = old_by_mac.get((host.get("mac") or "").upper())
        if old is not None and old["ip"] in old_by_ip:
            pairs.append((old, host))
            del old_by_ip[old["ip"]]
        else:
            unmatched.append(host)
    new = []
    for host in unmatched:
        old = old_by_ip.get(host["ip"])
        if old is None or (old.get("mac") and host.get("mac")):
            new.append(host["ip"])
        else:
            pairs.append((old, host))
            del old_by_ip[old["ip"]]
    return new, list(old_by_ip), pairs


def compare(previous: dict, current: dict) -> Changes:
    new, gone, pairs = _match(previous["hosts"], current["hosts"])
    profiles = {report.get("scan_profile") for report in (previous, current)}
    known = profiles <= {audit_scan.QUICK_PROFILE, audit_scan.SCAN_PROFILE}
    changes = Changes(new, gone, [], [], known)
    if not known:
        return changes

    def covered_ports(host: dict) -> set[tuple[int, str]]:
        return {(port["port"], port["protocol"]) for port in host["ports"]
                if port["protocol"] == "tcp"
                and (audit_scan.QUICK_PROFILE not in profiles or port["port"] in scanner.CAMERA_PORTS)}

    for old, host in pairs:
        before, after = covered_ports(old), covered_ports(host)
        changes.opened.extend((host["ip"], port, protocol) for port, protocol in sorted(after - before))
        changes.closed.extend((host["ip"], port, protocol) for port, protocol in sorted(before - after))
    return changes


def display(db, latest: tuple[int, dict] | None = None, *, summary: bool = False) -> None:
    latest = latest if latest is not None else storage.latest_scan(db)
    if not latest:
        print("No saved scan.")
        return
    scan_id, current = latest
    previous = storage.previous_scan(db, current["cidr"], scan_id)
    if previous is None:
        print(f"No previous scan for {watch.clean(current['cidr'])}.")
        return
    changes = compare(previous, current)
    ports = (f"ports opened {len(changes.opened)}, closed {len(changes.closed)}"
             if changes.ports_compared else "port coverage unknown")
    print(f"Changes on {watch.clean(current['cidr'])}: {len(changes.new)} new devices, "
          f"{len(changes.gone)} gone, {ports}.")
    if summary:
        return
    for label, addresses in (("New device", changes.new), ("Gone device", changes.gone)):
        for ip in addresses:
            print(f"  {label}: {watch.clean(ip)}")
    for label, entries in (("Opened", changes.opened), ("Closed", changes.closed)):
        for ip, port, protocol in entries:
            print(f"  {label}: {watch.clean(ip)} {watch.clean(port)}/{watch.clean(protocol)}")
