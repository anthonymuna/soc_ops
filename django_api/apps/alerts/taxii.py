"""Optional STIX 2.1 / TAXII 2.1 pull.

Disabled until TAXII_SERVER_URL and TAXII_COLLECTION_ID are set.
Uses httpx only so a missing TAXII server never breaks the API.
"""
import os
import re
from datetime import datetime

import httpx
from django.utils.dateparse import parse_datetime

from .models import ThreatIndicator

IPV4_RE = re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'", re.I)
DOMAIN_RE = re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.I)
URL_RE = re.compile(r"url:value\s*=\s*'([^']+)'", re.I)

ACCEPT = "application/taxii+json;version=2.1"


def _extract_value(pattern: str) -> str:
    for regex in (IPV4_RE, DOMAIN_RE, URL_RE):
        match = regex.search(pattern or "")
        if match:
            return match.group(1)[:255]
    return ""


def _objects_from_payload(payload):
    if isinstance(payload, dict):
        objects = payload.get("objects")
        if isinstance(objects, list):
            return objects
    return []


def _get(client, url, headers):
    response = client.get(url, headers=headers)
    response.raise_for_status()
    if not response.content:
        return {}
    return response.json()


def ingest_taxii():
    base = os.getenv("TAXII_SERVER_URL", "").rstrip("/")
    collection = os.getenv("TAXII_COLLECTION_ID", "")
    api_root = os.getenv("TAXII_API_ROOT", "").strip("/")
    user = os.getenv("TAXII_USER", "")
    password = os.getenv("TAXII_PASSWORD", "")
    if not base or not collection:
        return {
            "skipped": True,
            "reason": "Set TAXII_SERVER_URL and TAXII_COLLECTION_ID to enable ingest",
            "imported": 0,
        }

    headers = {"Accept": ACCEPT}
    auth = (user, password) if user else None
    imported = 0
    try:
        with httpx.Client(auth=auth, timeout=30.0, verify=False, follow_redirects=True) as client:
            root = api_root
            if not root:
                discovery = _get(client, f"{base}/taxii2/", headers)
                roots = discovery.get("api_roots") or []
                if not roots:
                    return {"skipped": False, "error": "TAXII discovery returned no api_roots", "imported": 0}
                root_url = roots[0].rstrip("/")
            else:
                root_url = f"{base}/{root}"

            objects_url = f"{root_url}/collections/{collection}/objects/?limit=200"
            payload = _get(client, objects_url, headers)
    except Exception as exc:
        return {"skipped": False, "error": str(exc), "imported": 0}

    for obj in _objects_from_payload(payload):
        if not isinstance(obj, dict):
            continue
        stix_id = str(obj.get("id") or "")
        if not stix_id:
            continue
        pattern = obj.get("pattern") or ""
        valid_raw = obj.get("valid_from")
        valid_from = parse_datetime(valid_raw) if isinstance(valid_raw, str) else None
        if valid_from and isinstance(valid_from, datetime) and valid_from.tzinfo is None:
            valid_from = None
        ThreatIndicator.objects.update_or_create(
            stix_id=stix_id,
            defaults={
                "indicator_type": obj.get("type") or "indicator",
                "name": (obj.get("name") or "")[:300],
                "pattern": pattern,
                "value": _extract_value(pattern),
                "source": (obj.get("created_by_ref") or base)[:200],
                "valid_from": valid_from,
                "raw": obj,
            },
        )
        imported += 1
    return {"skipped": False, "imported": imported, "collection": collection}
