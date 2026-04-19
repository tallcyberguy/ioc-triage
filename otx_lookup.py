#!/usr/bin/env python3
"""
AlienVault OTX Lookup — Threat intelligence via AlienVault OTX API.

Supports:
  - Subscribed pulses feed
  - IPv4 indicator lookups (all sections)
  - Domain indicator lookups (all sections)

API key can be configured via:
  1. Command line: --otx-key
  2. Environment variable: OTX_API_KEY
  3. Config file: ~/.config/malware-triage/config.json  (key: "otx_api_key")
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    import requests
except ImportError:
    print("Error: requests library required. Install with: pip install requests --break-system-packages")
    sys.exit(1)


BASE_URL = "https://otx.alienvault.com"

IPV4_SECTIONS = [
    "general",
    "reputation",
    "geo",
    "malware",
    "url_list",
    "passive_dns",
    "http_scans",
]

DOMAIN_SECTIONS = [
    "general",
    "geo",
    "malware",
    "url_list",
    "passive_dns",
    "whois",
    "http_scans",
]


# ---------------------------------------------------------------------------
# Config / key loading (mirrors triage.py pattern)
# ---------------------------------------------------------------------------

def _load_config() -> dict:
    config_paths = [
        Path(__file__).parent.parent / "config" / "config.json",
        Path(__file__).parent.parent / "config.json",
        Path("/mnt/user-data/uploads/config.json"),
        Path.home() / ".config" / "malware-triage" / "config.json",
        Path.home() / ".malware-triage.json",
        Path("config.json"),
    ]
    for p in config_paths:
        if p.exists():
            try:
                with open(p) as f:
                    return json.load(f)
            except Exception:
                continue
    return {}


def get_otx_key(cli_value: Optional[str] = None) -> Optional[str]:
    if cli_value:
        return cli_value
    env = os.environ.get("OTX_API_KEY")
    if env:
        return env
    config = _load_config()
    for k in ("otx_api_key", "alienvault_otx_key", "otx_key"):
        if k in config:
            return config[k]
    return None


# ---------------------------------------------------------------------------
# OTX Client
# ---------------------------------------------------------------------------

class OTXClient:
    """AlienVault OTX API client.

    Designed to be imported by triage.py — query_ip() and query_domain()
    return dicts in the same format as the other ThreatIntelClient sources.
    """

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key
        self.session = requests.Session()
        self.session.headers.update({
            "X-OTX-API-KEY": self.api_key or "",
            "Accept": "application/json",
            "User-Agent": "MalwareTriage/1.0 (OTX Lookup)",
        })

    def _is_configured(self) -> bool:
        return bool(self.api_key)

    def _get(self, path: str, params: Optional[dict] = None) -> Optional[dict]:
        url = f"{BASE_URL}{path}"
        try:
            resp = self.session.get(url, params=params, timeout=30)
            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 404:
                return {"error": "not_found", "status": 404}
            elif resp.status_code == 429:
                return {"error": "rate_limited", "status": 429}
            elif resp.status_code == 401:
                return {"error": "unauthorized", "status": 401}
            else:
                return {"error": f"http_{resp.status_code}", "status": resp.status_code}
        except requests.exceptions.Timeout:
            return {"error": "timeout"}
        except requests.exceptions.RequestException as e:
            return {"error": str(e)}
        except json.JSONDecodeError:
            return {"error": "invalid_json"}

    # ------------------------------------------------------------------
    # Pulses
    # ------------------------------------------------------------------

    def get_subscribed_pulses(self, page: int = 1) -> dict:
        """GET /api/v1/pulses/subscribed — paginated subscribed pulses feed."""
        if not self._is_configured():
            return {"source": "alienvault_otx", "found": False, "error": "no_api_key"}

        result = self._get("/api/v1/pulses/subscribed", params={"page": page})
        if not result or "error" in result:
            return {
                "source": "alienvault_otx",
                "found": False,
                "error": result.get("error") if result else "request_failed",
            }

        pulses = result.get("results", [])
        return {
            "source": "alienvault_otx",
            "found": bool(pulses),
            "page": page,
            "count": result.get("count", 0),
            "next": result.get("next"),
            "previous": result.get("previous"),
            "pulses": [
                {
                    "id": p.get("id"),
                    "name": p.get("name"),
                    "author": p.get("author_name"),
                    "description": p.get("description", "")[:200],
                    "created": p.get("created"),
                    "modified": p.get("modified"),
                    "tlp": p.get("tlp"),
                    "tags": p.get("tags", []),
                    "malware_families": p.get("malware_families", []),
                    "attack_ids": p.get("attack_ids", []),
                    "industries": p.get("industries", []),
                    "indicator_count": p.get("indicator_count", 0),
                }
                for p in pulses
            ],
        }

    # ------------------------------------------------------------------
    # IPv4
    # ------------------------------------------------------------------

    def get_ipv4_section(self, ip: str, section: str = "general") -> Optional[dict]:
        """GET /api/v1/indicators/IPv4/{ip}/{section}"""
        return self._get(f"/api/v1/indicators/IPv4/{ip}/{section}")

    def get_ipv4_all(self, ip: str) -> dict:
        """Query all IPv4 sections and merge into one result dict."""
        data = {}
        for section in IPV4_SECTIONS:
            result = self.get_ipv4_section(ip, section)
            if result and "error" not in result:
                data[section] = result
            time.sleep(0.3)
        return data

    def query_ip(self, ip: str) -> dict:
        """triage.py-compatible IP lookup — queries general + reputation + geo + malware."""
        if not self._is_configured():
            return {"source": "alienvault_otx", "found": False, "error": "no_api_key"}

        general = self.get_ipv4_section(ip, "general")
        if not general or "error" in general:
            return {
                "source": "alienvault_otx",
                "found": False,
                "error": general.get("error") if general else "request_failed",
            }

        pulse_count = general.get("pulse_info", {}).get("count", 0)
        pulses = general.get("pulse_info", {}).get("pulses", [])
        reputation = general.get("reputation", 0)

        # Extra sections
        time.sleep(0.3)
        rep_data = self.get_ipv4_section(ip, "reputation") or {}
        time.sleep(0.3)
        malware_data = self.get_ipv4_section(ip, "malware") or {}
        time.sleep(0.3)
        pdns_data = self.get_ipv4_section(ip, "passive_dns") or {}

        malware_samples = malware_data.get("data", [])
        malware_families = list({
            s.get("detections", {}).get("Avast") or
            s.get("detections", {}).get("ClamAV") or
            s.get("detections", {}).get("Avira")
            for s in malware_samples
            if s.get("detections")
        } - {None})

        pulse_names = [p.get("name") for p in pulses[:5] if p.get("name")]

        passive_dns = [
            {
                "hostname": r.get("hostname"),
                "last_seen": r.get("last"),
            }
            for r in pdns_data.get("passive_dns", [])[:10]
            if r.get("hostname")
        ]

        return {
            "source": "alienvault_otx",
            "found": pulse_count > 0 or reputation < 0,
            "ip": ip,
            "country": general.get("country_name"),
            "country_code": general.get("country_code"),
            "asn": general.get("asn"),
            "reputation": reputation,
            "pulse_count": pulse_count,
            "pulse_names": pulse_names,
            "malware_sample_count": len(malware_samples),
            "malware_families": malware_families,
            "activity": rep_data.get("reputation", {}).get("activities", []),
            "passive_dns": passive_dns,
        }

    # ------------------------------------------------------------------
    # Domain
    # ------------------------------------------------------------------

    def get_domain_section(self, domain: str, section: str = "general") -> Optional[dict]:
        """GET /api/v1/indicators/domain/{domain}/{section}"""
        return self._get(f"/api/v1/indicators/domain/{domain}/{section}")

    def get_domain_all(self, domain: str) -> dict:
        """Query all domain sections and merge into one result dict."""
        data = {}
        for section in DOMAIN_SECTIONS:
            result = self.get_domain_section(domain, section)
            if result and "error" not in result:
                data[section] = result
            time.sleep(0.3)
        return data

    def query_domain(self, domain: str) -> dict:
        """triage.py-compatible domain lookup — queries general + malware + passive_dns."""
        if not self._is_configured():
            return {"source": "alienvault_otx", "found": False, "error": "no_api_key"}

        general = self.get_domain_section(domain, "general")
        if not general or "error" in general:
            return {
                "source": "alienvault_otx",
                "found": False,
                "error": general.get("error") if general else "request_failed",
            }

        pulse_count = general.get("pulse_info", {}).get("count", 0)
        pulses = general.get("pulse_info", {}).get("pulses", [])

        time.sleep(0.3)
        malware_data = self.get_domain_section(domain, "malware") or {}
        time.sleep(0.3)
        pdns_data = self.get_domain_section(domain, "passive_dns") or {}

        malware_samples = malware_data.get("data", [])
        passive_dns = [
            {"hostname": r.get("hostname"), "address": r.get("address"), "last": r.get("last")}
            for r in pdns_data.get("passive_dns", [])[:5]
        ]
        pulse_names = [p.get("name") for p in pulses[:5] if p.get("name")]

        return {
            "source": "alienvault_otx",
            "found": pulse_count > 0,
            "domain": domain,
            "pulse_count": pulse_count,
            "pulse_names": pulse_names,
            "malware_sample_count": len(malware_samples),
            "passive_dns": passive_dns,
            "alexa": general.get("alexa"),
            "whois": general.get("whois"),
        }


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def _fmt_pulses(result: dict) -> str:
    lines = []
    lines.append("=" * 70)
    lines.append("OTX SUBSCRIBED PULSES")
    lines.append("=" * 70)
    lines.append(f"Page {result.get('page')} | Total pulses: {result.get('count', 0)}")
    if result.get("next"):
        lines.append(f"Next page available")

    for p in result.get("pulses", []):
        lines.append("")
        lines.append(f"  [{p.get('tlp', 'N/A').upper()}] {p.get('name')}")
        lines.append(f"    Author:    {p.get('author')}")
        lines.append(f"    Modified:  {p.get('modified')}")
        lines.append(f"    IOCs:      {p.get('indicator_count', 0)}")
        if p.get("tags"):
            lines.append(f"    Tags:      {', '.join(p['tags'][:8])}")
        if p.get("malware_families"):
            lines.append(f"    Malware:   {', '.join(str(m) for m in p['malware_families'][:5])}")
        if p.get("description"):
            lines.append(f"    Desc:      {p['description'][:120]}")

    lines.append("=" * 70)
    return "\n".join(lines)


def _fmt_ip(result: dict) -> str:
    lines = []
    lines.append("=" * 70)
    lines.append(f"OTX IPv4 REPORT: {result.get('ip', 'N/A')}")
    lines.append("=" * 70)

    if result.get("error"):
        lines.append(f"Error: {result['error']}")
        return "\n".join(lines)

    found = result.get("found", False)
    verdict = "SUSPICIOUS / MALICIOUS" if found else "CLEAN / UNKNOWN"
    lines.append(f"Verdict:     {verdict}")
    lines.append(f"Country:     {result.get('country')} ({result.get('country_code')})")
    lines.append(f"ASN:         {result.get('asn')}")
    lines.append(f"Reputation:  {result.get('reputation')} (negative = bad)")
    lines.append(f"Pulse hits:  {result.get('pulse_count', 0)}")
    if result.get("pulse_names"):
        for name in result["pulse_names"]:
            lines.append(f"  - {name}")
    lines.append(f"Malware samples seen: {result.get('malware_sample_count', 0)}")
    if result.get("malware_families"):
        lines.append(f"Malware families: {', '.join(result['malware_families'])}")
    if result.get("activity"):
        lines.append(f"Activity types: {', '.join(str(a) for a in result['activity'][:5])}")
    lines.append("=" * 70)
    return "\n".join(lines)


def _fmt_domain(result: dict) -> str:
    lines = []
    lines.append("=" * 70)
    lines.append(f"OTX DOMAIN REPORT: {result.get('domain', 'N/A')}")
    lines.append("=" * 70)

    if result.get("error"):
        lines.append(f"Error: {result['error']}")
        return "\n".join(lines)

    found = result.get("found", False)
    verdict = "SUSPICIOUS / MALICIOUS" if found else "CLEAN / UNKNOWN"
    lines.append(f"Verdict:     {verdict}")
    lines.append(f"Pulse hits:  {result.get('pulse_count', 0)}")
    if result.get("pulse_names"):
        for name in result["pulse_names"]:
            lines.append(f"  - {name}")
    lines.append(f"Malware samples seen: {result.get('malware_sample_count', 0)}")
    if result.get("alexa"):
        lines.append(f"Alexa rank:  {result.get('alexa')}")
    if result.get("passive_dns"):
        lines.append("Passive DNS (last 5):")
        for r in result["passive_dns"]:
            lines.append(f"  {r.get('hostname')} -> {r.get('address')}  (last: {r.get('last')})")
    lines.append("=" * 70)
    return "\n".join(lines)


def _fmt_section(section_name: str, data: dict) -> str:
    lines = [f"\n--- {section_name.upper()} ---"]
    lines.append(json.dumps(data, indent=2, default=str))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="AlienVault OTX threat intelligence lookup",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s pulses                           # Subscribed pulses (page 1)
  %(prog)s pulses --page 3                  # Subscribed pulses (page 3)
  %(prog)s ip 8.8.8.8                       # IPv4 triage (general+rep+malware)
  %(prog)s ip 8.8.8.8 --section geo         # Single section
  %(prog)s ip 8.8.8.8 --all-sections        # All IPv4 sections
  %(prog)s domain evil.com                  # Domain triage (general+malware+pdns)
  %(prog)s domain evil.com --section whois  # Single section
  %(prog)s domain evil.com --all-sections   # All domain sections
  %(prog)s ip 8.8.8.8 -f json               # JSON output

API key (priority order):
  1. --otx-key <KEY>
  2. Environment variable: OTX_API_KEY
  3. Config file key "otx_api_key" in ~/.config/malware-triage/config.json
        """
    )

    parser.add_argument(
        "mode",
        choices=["pulses", "ip", "domain"],
        help="Lookup mode",
    )
    parser.add_argument(
        "indicator",
        nargs="?",
        help="IP address or domain (not required for 'pulses')",
    )
    parser.add_argument(
        "--section",
        help="Query a single specific section instead of the default triage set",
    )
    parser.add_argument(
        "--all-sections",
        action="store_true",
        help="Query and print all available sections",
    )
    parser.add_argument(
        "--page",
        type=int,
        default=1,
        help="Page number for pulses (default: 1)",
    )
    parser.add_argument(
        "-f", "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--otx-key",
        help="AlienVault OTX API key",
    )

    args = parser.parse_args()

    api_key = get_otx_key(args.otx_key)
    if not api_key:
        print("[!] No OTX API key found. Use --otx-key, set OTX_API_KEY env var, "
              "or add 'otx_api_key' to ~/.config/malware-triage/config.json", file=sys.stderr)
        sys.exit(1)

    client = OTXClient(api_key)

    # ---- Pulses ----
    if args.mode == "pulses":
        result = client.get_subscribed_pulses(page=args.page)
        if args.format == "json":
            print(json.dumps(result, indent=2, default=str))
        else:
            print(_fmt_pulses(result))
        return

    # ---- IP / Domain ----
    if not args.indicator:
        parser.error(f"'indicator' argument is required for mode '{args.mode}'")

    if args.mode == "ip":
        if args.all_sections:
            data = client.get_ipv4_all(args.indicator)
            if args.format == "json":
                print(json.dumps(data, indent=2, default=str))
            else:
                for section, content in data.items():
                    print(_fmt_section(section, content))
        elif args.section:
            data = client.get_ipv4_section(args.indicator, args.section)
            if args.format == "json":
                print(json.dumps(data, indent=2, default=str))
            else:
                print(_fmt_section(args.section, data))
        else:
            result = client.query_ip(args.indicator)
            if args.format == "json":
                print(json.dumps(result, indent=2, default=str))
            else:
                print(_fmt_ip(result))

    elif args.mode == "domain":
        if args.all_sections:
            data = client.get_domain_all(args.indicator)
            if args.format == "json":
                print(json.dumps(data, indent=2, default=str))
            else:
                for section, content in data.items():
                    print(_fmt_section(section, content))
        elif args.section:
            data = client.get_domain_section(args.indicator, args.section)
            if args.format == "json":
                print(json.dumps(data, indent=2, default=str))
            else:
                print(_fmt_section(args.section, data))
        else:
            result = client.query_domain(args.indicator)
            if args.format == "json":
                print(json.dumps(result, indent=2, default=str))
            else:
                print(_fmt_domain(result))


if __name__ == "__main__":
    main()
