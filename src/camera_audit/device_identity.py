"""Read ONVIF device identity and look up specific names in NVD."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from . import nvd, onvif, preview, watch


GENERIC = set("a any available cam camera cctv default device digital dvr generic hd ipc ip manufacturer model "
              "na name network no none not nvr oem onvif other product security standard test unknown unspecified "
              "video webcam".split())
IDENTIFIER = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-f]{2}-){5}[0-9a-f]{2}\b", re.I)


def _specific(value: str) -> str | None:
    value = " ".join(value.split())
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 .&+_-]{0,79}", value) or IDENTIFIER.search(value):
        return None
    words = re.findall(r"[a-z0-9]+", value.lower())
    return value if any(word not in GENERIC and not word.isdecimal() for word in words) else None


def _read_info(db, scan_id: int, host: dict) -> tuple[dict | None, str, bool]:
    ip = host["ip"]
    try:
        record = watch._fresh_record(host, scan_id, db)
        endpoint = record["onvif_url"]
        if not endpoint:
            return None, "no endpoint", False
        onvif.validate_device_url(endpoint, ip, ("http", "https"))
        if urlsplit(endpoint).query:
            return None, "invalid endpoint", False
        try:
            return onvif.get_device_information(endpoint, ip), "answered", True
        except onvif.OnvifAuthRequired:
            if record["approved_ip"] != ip:
                return None, "authentication required", False
            username, password = watch._saved_credentials(record)
            if not username or password is None:
                return None, "saved credentials unavailable", False
            return onvif.get_device_information(endpoint, ip, username, password), "answered", False
    except onvif.OnvifAuthRequired:
        return None, "saved credentials rejected", False
    except preview.PreviewError:
        return None, "saved credentials unavailable", False
    except ValueError:
        return None, "invalid endpoint", False
    except onvif.OnvifError:
        return None, "request unavailable", False


def read(db, scan_id: int, host: dict, *, offline: bool = False) -> tuple[dict, bool]:
    info, status, unauthenticated = _read_info(db, scan_id, host)
    updates = {"device_info": info, "device_info_status": status,
               "keyword_matches": [], "keyword_nvd_status": None}
    if info:
        manufacturer, model = (_specific(info[key]) for key in ("manufacturer", "model"))
        if manufacturer and model:
            matches, lookup_status, fetched_at = nvd.NVDClient(db, offline=offline).lookup_keywords(manufacturer, model)
            updates["keyword_nvd_status"] = lookup_status
            updates["keyword_matches"] = [
                {**match, "status": "keyword match, unconfirmed", "fetched_at": fetched_at} for match in matches
            ]
    return updates, unauthenticated
