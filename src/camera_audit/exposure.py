"""Read-only UPnP IGD inspection of the default IPv4 gateway."""

from __future__ import annotations

import http.client
import re
import socket
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from . import local_network, storage, watch


TIMEOUT = 2.0
MAX_XML = 128 * 1024
MAX_MAPPINGS = 256
SSDP = ("239.255.255.250", 1900)
SERVICES = re.compile(r"urn:schemas-upnp-org:service:WAN(?:IP|PPP)Connection:[12]")
FIELDS = ("NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient",
          "NewEnabled", "NewRemoteHost", "NewPortMappingDescription")


@dataclass
class Exposure:
    status: str
    external_ip: str | None = None
    mappings: list[dict] = field(default_factory=list)


def _gateway_url(url: str, gateway: str):
    if any(not char.isprintable() or char.isspace() for char in url) or "\\" in url:
        raise ValueError("Invalid gateway URL.")
    parsed = urlsplit(url)
    if (parsed.scheme != "http" or parsed.hostname != gateway or parsed.username is not None
            or parsed.password is not None or parsed.fragment or parsed.port == 0):
        raise ValueError("UPnP URL must use HTTP on the default gateway.")
    return parsed


def _resolve(base: str, reference: str, gateway: str) -> str:
    if any(not char.isprintable() or char.isspace() for char in reference) or "\\" in reference:
        raise ValueError("Invalid gateway URL reference.")
    url = urljoin(base, reference)
    _gateway_url(url, gateway)
    return url


def _location(gateway: str) -> str | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        for version in (1, 2):
            request = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                       'MAN: "ssdp:discover"\r\nMX: 1\r\n'
                       f"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:{version}\r\n\r\n")
            sock.sendto(request.encode("ascii"), SSDP)
        deadline = time.monotonic() + TIMEOUT
        while (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                payload, source = sock.recvfrom(8193)
            except TimeoutError:
                break
            if source[0] != gateway or len(payload) > 8192:
                continue
            lines = payload.decode("latin-1").split("\r\n")
            if not re.fullmatch(r"HTTP/1\.[01] 200(?: .*)?", lines[0]):
                continue
            for line in lines[1:]:
                name, _, value = line.partition(":")
                if name.lower() == "location":
                    url = value.strip()
                    try:
                        _gateway_url(url, gateway)
                    except ValueError:
                        continue
                    return url
    return None


def _xml(url: str, gateway: str, *, body: bytes | None = None,
         soap_action: str | None = None) -> tuple[int, ET.Element]:
    parsed = _gateway_url(url, gateway)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    headers = {"Accept-Encoding": "identity"}
    if soap_action:
        headers.update({"SOAPAction": f'"{soap_action}"', "Content-Type": "text/xml; charset=utf-8"})
    connection = http.client.HTTPConnection(gateway, parsed.port, timeout=TIMEOUT)
    try:
        connection.request("POST" if body is not None else "GET", target, body=body, headers=headers)
        with connection.getresponse() as response:
            if response.status != 200 and not (body is not None and response.status == 500):
                raise ValueError("Unexpected UPnP HTTP status.")
            if response.length is not None and response.length > MAX_XML:
                raise ValueError("UPnP response exceeds size limit.")
            content = response.read(MAX_XML + 1)
            status = response.status
    finally:
        connection.close()
    if len(content) > MAX_XML:
        raise ValueError("UPnP response exceeds size limit.")
    xml = content.decode("utf-8-sig")
    if "<!DOCTYPE" in xml or "\0" in xml:
        raise ValueError("Unsupported UPnP XML.")
    return status, ET.fromstring(xml)


def _element(root: ET.Element, name: str) -> ET.Element | None:
    return next((el for el in root.iter() if el.tag.rsplit("}", 1)[-1] == name), None)


def _value(root: ET.Element, name: str) -> str:
    el = _element(root, name)
    return (el.text or "").strip() if el is not None else ""


def _service(location: str, gateway: str) -> tuple[str, str]:
    _, description = _xml(location, gateway)
    base = _value(description, "URLBase")
    if base:
        _gateway_url(base, gateway)
    for service in description.iter():
        if service.tag.rsplit("}", 1)[-1] != "service":
            continue
        kind = _value(service, "serviceType")
        control = _value(service, "controlURL")
        if SERVICES.fullmatch(kind) and control:
            return kind, _resolve(base or location, control, gateway)
    raise ValueError("No compatible IGD service.")


def _soap(url: str, gateway: str, service: str, index: int | None = None) -> ET.Element | None:
    action = "GetExternalIPAddress" if index is None else "GetGenericPortMappingEntry"
    argument = "" if index is None else f"<NewPortMappingIndex>{index}</NewPortMappingIndex>"
    body = ('<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
            f'<s:Body><u:{action} xmlns:u="{service}">{argument}</u:{action}></s:Body></s:Envelope>')
    status, root = _xml(url, gateway, body=body.encode("ascii"), soap_action=f"{service}#{action}")
    fault = _element(root, "Fault")
    if fault is not None and index is not None and _value(fault, "errorCode") == "713":
        return None
    reply = _element(root, action + "Response")
    if status != 200 or fault is not None or reply is None:
        raise ValueError("Unexpected UPnP SOAP response.")
    return reply


_UPNP_ERRORS = (OSError, ValueError, http.client.HTTPException, ET.ParseError)


def inspect(camera_ips: set[str]) -> Exposure:
    try:
        gateway = str(local_network.default_gateway())
        location = _location(gateway)
        if location is None:
            return Exposure("No UPnP answer from the default gateway. Exposure unknown.")
        service, control = _service(location, gateway)
    except _UPNP_ERRORS:
        return Exposure("UPnP gateway discovery or description failed. Exposure unknown.")

    result = Exposure("UPnP mapping list complete for the discovered IGD service.")
    try:
        reply = _soap(control, gateway, service)
        result.external_ip = _value(reply, "NewExternalIPAddress") or None
    except _UPNP_ERRORS:
        pass
    try:
        for index in range(MAX_MAPPINGS):
            reply = _soap(control, gateway, service, index)
            if reply is None:
                break
            mapping = {key: _value(reply, key) for key in FIELDS}
            if not all(mapping[key] for key in FIELDS[:4]):
                raise ValueError("Incomplete UPnP mapping.")
            mapping["camera_candidate"] = mapping["NewInternalClient"] in camera_ips
            result.mappings.append(mapping)
        else:
            result.status = "UPnP mapping limit reached. Additional mappings are unknown."
    except _UPNP_ERRORS:
        result.status = "UPnP mapping list unavailable or incomplete. Exposure unknown."
    return result


def display(db) -> None:
    latest = storage.latest_scan(db)
    candidates = {host["ip"] for host in latest[1]["hosts"] if host.get("camera_candidate")} if latest else set()
    result = inspect(candidates)
    print(result.status)
    print(f"External IP: {watch.clean(result.external_ip) if result.external_ip else 'unknown'}")
    for item in result.mappings:
        marker = " [camera candidate in latest scan]" if item["camera_candidate"] else ""
        external, protocol, port, client, enabled, remote, description = (
            watch.clean(item[key]) for key in FIELDS)
        print(f"  {external}/{protocol} -> {client}:{port}{marker} "
              f"(enabled: {enabled or '?'}, remote: {remote or 'any'}) {description}")
    print("Manual router forwards are not visible.")
