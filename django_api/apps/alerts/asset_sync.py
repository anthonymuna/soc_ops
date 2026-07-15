import logging
import fcntl
import os
import threading
import time

import httpx
from django.utils import timezone

logger = logging.getLogger("ngao.assets")

WAZUH_API_URL = os.getenv("WAZUH_API_URL", "")
WAZUH_API_USER = os.getenv("WAZUH_API_USER", "wazuh-wui")
WAZUH_API_PASS = os.getenv("WAZUH_API_PASS", "")
SYNC_INTERVAL_SECONDS = int(os.getenv("ASSET_SYNC_INTERVAL_SECONDS", str(24 * 3600)))

_started = False
_lock_file = None


def _get_wazuh_token():
    with httpx.Client(verify=False, timeout=15) as client:
        response = client.post(
            f"{WAZUH_API_URL.rstrip('/')}/security/user/authenticate",
            auth=(WAZUH_API_USER, WAZUH_API_PASS),
        )
        response.raise_for_status()
        return response.json()["data"]["token"]


def sync_assets_from_wazuh():
    from .models import Asset
    from apps.reports.site_mapping import get_site_for_ip

    if not WAZUH_API_URL or not WAZUH_API_PASS:
        logger.info("Wazuh asset sync skipped - WAZUH_API_URL or WAZUH_API_PASS not configured")
        return

    token = _get_wazuh_token()
    with httpx.Client(verify=False, timeout=30) as client:
        response = client.get(
            f"{WAZUH_API_URL.rstrip('/')}/agents",
            headers={"Authorization": f"Bearer {token}"},
            params={"limit": 500},
        )
        response.raise_for_status()
        agents = response.json().get("data", {}).get("affected_items", [])

    processed = 0
    for agent in agents:
        if agent.get("id") == "000":
            continue
        ip_address = agent.get("ip") or None
        os_info = agent.get("os") or {}
        site = get_site_for_ip(ip_address or "")
        hostname = agent.get("name") or f"wazuh-agent-{agent.get('id')}"
        Asset.objects.update_or_create(
            wazuh_agent_id=agent.get("id", ""),
            defaults={
                "hostname": hostname,
                "ip_address": ip_address,
                "os_platform": os_info.get("platform", ""),
                "os_version": os_info.get("version", ""),
                "last_seen": timezone.now(),
                "is_active": agent.get("status") == "active",
                "site": site,
            },
        )
        processed += 1
    logger.info("Asset sync complete - %s Wazuh agents processed", processed)


def run_asset_sync_loop():
    time.sleep(30)
    while True:
        try:
            sync_assets_from_wazuh()
        except Exception as exc:
            logger.error("Asset sync from Wazuh failed: %s", exc, exc_info=True)
        time.sleep(SYNC_INTERVAL_SECONDS)


def start_worker():
    global _started, _lock_file
    if _started:
        return
    lock_file = open("/tmp/ngao_asset_sync.lock", "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        logger.info("Asset sync worker already owned by another process")
        return
    _lock_file = lock_file
    _started = True
    threading.Thread(target=run_asset_sync_loop, daemon=True, name="AssetSyncWorker").start()
