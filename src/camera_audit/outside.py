"""What Shodan InternetDB already knows about this network's own public address."""

from __future__ import annotations

import ipaddress

import requests

from . import local_network, scanner, watch


ADDRESS_URL = "https://api.ipify.org"
INTERNETDB_URL = "https://internetdb.shodan.io/"
MAX_RESPONSE = 256 * 1024


def _get(url: str) -> requests.Response:
    try:
        response = requests.get(url, timeout=8, allow_redirects=False,
                                headers={"User-Agent": "camera-audit/0.2"})
    except requests.RequestException as exc:
        raise ValueError("Outside lookup failed; check the internet connection.") from exc
    if len(response.content) > MAX_RESPONSE:
        raise ValueError("Outside lookup returned an oversized response.")
    return response


def public_ip() -> str:
    response = _get(ADDRESS_URL)
    if response.status_code != 200:
        raise ValueError("Could not determine the public IP address.")
    address = ipaddress.IPv4Address(response.text.strip())
    if not address.is_global:
        raise ValueError("The reported address is not a public IPv4 address.")
    return str(address)


def lookup(ip: str) -> dict | None:
    """Return InternetDB's record, or None when it has nothing for this address."""
    response = _get(INTERNETDB_URL + ip)
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        raise ValueError(f"InternetDB returned HTTP {response.status_code}.")
    try:
        data = response.json()
        return {"ports": sorted(int(port) for port in data["ports"]),
                "vulns": [str(item) for item in data.get("vulns", [])],
                "hostnames": [str(item) for item in data.get("hostnames", [])],
                "tags": [str(item) for item in data.get("tags", [])]}
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError("InternetDB returned an unexpected response.") from exc


def display() -> None:
    # Raises on a VPN default route, where the public address is not this network's.
    local_network.detect()
    print("This sends your public IP address to api.ipify.org (to learn it) and to Shodan InternetDB.")
    print("Use it only on a network that is yours or that you are authorized to test.")
    if not watch._yes("Continue? [y/N] "):
        print("Cancelled. Nothing was sent.")
        return
    ip = public_ip()
    record = lookup(ip)
    print(f"Public IP: {ip}")
    if record is None:
        print("InternetDB has no record for this address. That does not prove nothing is exposed.")
    else:
        print(f"Open ports seen from the internet: {', '.join(map(str, record['ports'])) or 'none listed'}")
        notable = [port for port in record["ports"] if port == 23 or port in scanner.CAMERA_PORTS]
        if notable:
            print(f"Worth checking (web, camera or telnet ports): {', '.join(map(str, notable))}")
        for label, key in (("Hostnames", "hostnames"), ("Tags", "tags"), ("Possible CVEs (unconfirmed)", "vulns")):
            if record[key]:
                print(watch.clean(f"{label}: {', '.join(record[key][:20])}"))
    print("Data can be days old. Behind carrier NAT the address is shared with other customers.")
