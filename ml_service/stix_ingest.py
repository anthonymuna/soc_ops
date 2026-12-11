"""Optional TAXII 2.1 indicator pull.

Set TAXII_DISCOVERY_URL, TAXII_COLLECTION_ID, and optionally TAXII_USER / TAXII_PASSWORD.
Returns indicator values (IPv4, domain, hash) from the first page of the collection.
"""
import os
import requests


def pull_indicators(limit: int = 100):
    discovery = os.getenv("TAXII_DISCOVERY_URL", "").rstrip("/")
    collection = os.getenv("TAXII_COLLECTION_ID", "")
    if not discovery or not collection:
        return {"enabled": False, "indicators": []}

    auth = None
    user = os.getenv("TAXII_USER", "")
    password = os.getenv("TAXII_PASSWORD", "")
    if user:
        auth = (user, password)

    headers = {"Accept": "application/taxii+json;version=2.1"}
    api_root = discovery
    if discovery.endswith("/taxii2"):
        roots = requests.get(discovery, headers=headers, auth=auth, timeout=20)
        roots.raise_for_status()
        api_roots = roots.json().get("api_roots") or []
        if not api_roots:
            return {"enabled": True, "indicators": [], "error": "no api roots"}
        api_root = api_roots[0].rstrip("/")

    url = f"{api_root}/collections/{collection}/objects/"
    resp = requests.get(
        url,
        headers={**headers, "Accept": "application/stix+json;version=2.1"},
        params={"limit": limit},
        auth=auth,
        timeout=30,
    )
    resp.raise_for_status()
    indicators = []
    for obj in resp.json().get("objects", []):
        if obj.get("type") != "indicator":
            continue
        indicators.append({
            "id": obj.get("id"),
            "name": obj.get("name"),
            "pattern": obj.get("pattern"),
            "valid_from": obj.get("valid_from"),
        })
    return {"enabled": True, "indicators": indicators}
