"""One-shot Wazuh manager operations.

List active agents or restart one agent. This does not run inside the poll loop.
Usage:
  python agent_ops.py list
  python agent_ops.py restart <agent_id>
"""
import os
import sys
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

API = os.getenv("WAZUH_API_URL", "https://127.0.0.1:55000").rstrip("/")
USER = os.getenv("WAZUH_API_USER", "wazuh-wui")
PASSWORD = os.getenv("WAZUH_API_PASS", "")


def token():
    if not PASSWORD:
        raise SystemExit("WAZUH_API_PASS is required")
    resp = requests.post(
        f"{API}/security/user/authenticate",
        auth=(USER, PASSWORD),
        verify=False,
        timeout=15,
    )
    resp.raise_for_status()
    return resp.json()["data"]["token"]


def headers():
    return {"Authorization": f"Bearer {token()}"}


def list_agents():
    resp = requests.get(
        f"{API}/agents",
        headers=headers(),
        params={"limit": 500},
        verify=False,
        timeout=20,
    )
    resp.raise_for_status()
    items = resp.json().get("data", {}).get("affected_items", [])
    for agent in items:
        print(f"{agent.get('id')}\t{agent.get('status')}\t{agent.get('name')}\t{agent.get('ip')}")
    return items


def restart_agent(agent_id: str):
    resp = requests.put(
        f"{API}/agents/restart",
        headers=headers(),
        params={"agents_list": agent_id},
        verify=False,
        timeout=20,
    )
    resp.raise_for_status()
    print(resp.json())


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("list", "restart"):
        raise SystemExit("usage: agent_ops.py list | restart <agent_id>")
    if sys.argv[1] == "list":
        list_agents()
    else:
        if len(sys.argv) != 3:
            raise SystemExit("usage: agent_ops.py restart <agent_id>")
        restart_agent(sys.argv[2])
