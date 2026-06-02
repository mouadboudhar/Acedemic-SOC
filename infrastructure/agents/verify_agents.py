#!/usr/bin/env python3
"""
Stage 2 — Verify Wazuh agent enrollment via the Wazuh REST API.

Authenticates against https://localhost:55000 using credentials from
infrastructure/.env:

    WAZUH_API_USER       (default: wazuh-wui)
    WAZUH_API_PASSWORD   (falls back to API_PASSWORD if unset)

Lists every enrolled agent with name, ID, status, OS and last keepalive, then
exits 1 if fewer than 2 endpoint agents are Active (the manager, agent 000, is
shown but not counted toward the requirement).

Uses only the Python standard library — no `pip install` required.
"""
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

API_URL = os.environ.get("WAZUH_API_URL", "https://localhost:55000")

# Self-signed lab certificate — skip verification.
_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE


def load_env() -> dict:
    """Read infrastructure/.env (and let real env vars override it)."""
    env = {}
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    for key in ("WAZUH_API_USER", "WAZUH_API_PASSWORD", "API_PASSWORD", "WAZUH_API_URL"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _request(method: str, path: str, *, auth=None, token=None) -> dict:
    req = urllib.request.Request(f"{API_URL}{path}", method=method)
    if auth:
        creds = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req.add_header("Authorization", f"Basic {creds}")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, context=_SSL_CTX, timeout=15) as resp:
        return json.load(resp)


def main() -> int:
    env = load_env()
    user = env.get("WAZUH_API_USER", "wazuh-wui")
    password = env.get("WAZUH_API_PASSWORD") or env.get("API_PASSWORD")
    if not password:
        print("ERROR: no API password found. Set WAZUH_API_PASSWORD or API_PASSWORD in .env.")
        return 2

    # 1. Authenticate -> short-lived JWT.
    try:
        auth_resp = _request("POST", "/security/user/authenticate?raw=true", auth=(user, password))
    except urllib.error.HTTPError as exc:
        print(f"ERROR: authentication failed (HTTP {exc.code}). Check WAZUH_API_USER/password.")
        return 2
    except (urllib.error.URLError, OSError) as exc:
        print(f"ERROR: cannot reach the Wazuh API at {API_URL}: {exc}")
        print("       Is the stack up?  docker compose ps wazuh.manager")
        return 2

    # raw=true returns the bare token string; older versions return JSON.
    token = auth_resp if isinstance(auth_resp, str) else auth_resp.get("data", {}).get("token")
    if not token:
        print("ERROR: could not obtain an API token.")
        return 2

    # 2. List agents.
    try:
        data = _request("GET", "/agents?limit=500", token=token)
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        print(f"ERROR: could not list agents: {exc}")
        return 2

    agents = data.get("data", {}).get("affected_items", [])

    header = f"{'NAME':<18} {'ID':<5} {'STATUS':<12} {'OS':<26} {'LAST KEEPALIVE'}"
    print(header)
    print("-" * len(header))

    active_endpoints = 0
    for agent in agents:
        agent_id = agent.get("id", "-")
        name = agent.get("name", "-")
        status = agent.get("status", "-")
        os_info = agent.get("os", {}) or {}
        os_str = (f"{os_info.get('name', '')} {os_info.get('version', '')}".strip()
                  or os_info.get("uname", "-"))
        keepalive = agent.get("lastKeepAlive", "-")
        label = " (manager)" if agent_id == "000" else ""
        print(f"{name + label:<18} {agent_id:<5} {status:<12} {os_str:<26} {keepalive}")
        if status == "active" and agent_id != "000":
            active_endpoints += 1

    print()
    print(f"Active endpoint agents (manager 000 excluded): {active_endpoints}")

    if active_endpoints < 2:
        print("FAIL: fewer than 2 endpoint agents are Active.")
        return 1

    print("PASS: at least 2 endpoint agents are Active.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
