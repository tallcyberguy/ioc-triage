# IOC Triage

Multi-source threat intelligence lookup tool for IPs, domains, file hashes, and URLs. Designed for SOC analysts who need fast, actionable context during alert triage — without switching between browser tabs.

---

## Features

- **Auto-detection** — pass any IOC and the type is detected automatically (IPv4, domain, hash, URL)
- **6 TI sources** queried per lookup — MalwareBazaar, ThreatFox, URLhaus, VirusTotal, AbuseIPDB, AlienVault OTX
- **Hostname / Passive DNS** enrichment for IPs — aggregated from VT resolutions, OTX passive DNS, AbuseIPDB rDNS, and live reverse DNS
- **WHOIS domain age** — flags newly registered domains (< 30 days) as a high-risk signal
- **VT URL scanning** — checks URL scan history across 70+ engines including redirect chain and page title
- **Colored terminal output** — red/yellow/green verdict highlighting, auto-disabled when piping to files
- **Batch mode** — process a file of IOCs line by line
- **JSON output** — machine-readable output for SIEM/automation pipelines
- **Config file** — store API keys once, no flags needed at runtime

---

## Sources

| Source | IOC Types | API Key Required |
|--------|-----------|-----------------|
| [VirusTotal](https://www.virustotal.com) | Hash, IP, Domain, URL | Yes (free tier) |
| [AbuseIPDB](https://www.abuseipdb.com) | IP | Yes (free tier) |
| [MalwareBazaar](https://bazaar.abuse.ch) | Hash | Yes (free — abuse.ch account) |
| [ThreatFox](https://threatfox.abuse.ch) | Hash, IP, Domain, URL | Yes (free — abuse.ch account) |
| [URLhaus](https://urlhaus.abuse.ch) | URL, Domain, IP, Hash | Optional (abuse.ch account) |
| [AlienVault OTX](https://otx.alienvault.com) | IP, Domain | Yes (free) |
| WHOIS | Domain | No |
| Reverse DNS | IP | No |

---

## Installation

```bash
git clone https://github.com/tallcyberguy/ioc-triage.git
cd ioc-triage
pip install requests python-whois --break-system-packages
```

---

## Configuration

Copy the example config and fill in your API keys:

```bash
cp config.json.example config.json
```

Edit `config.json`:

```json
{
  "virustotal_api_key": "YOUR_VT_API_KEY_HERE",
  "abuseipdb_api_key": "YOUR_ABUSEIPDB_API_KEY_HERE",
  "abusech_auth_key": "YOUR_ABUSECH_AUTH_KEY_HERE",
  "otx_api_key": "YOUR_OTX_API_KEY_HERE"
}
```

The tool loads config from these locations in priority order:
1. `config/config.json` (next to the script)
2. `/mnt/user-data/uploads/config.json` (Claude Desktop)
3. `~/.config/malware-triage/config.json`
4. `./config.json` (current directory)

You can also use environment variables or CLI flags:

```bash
export VIRUSTOTAL_API_KEY=your_key
export ABUSEIPDB_API_KEY=your_key
export ABUSECH_AUTH_KEY=your_key
export OTX_API_KEY=your_key
```

Get your free API keys:
- **VirusTotal**: https://www.virustotal.com/gui/my-apikey
- **AbuseIPDB**: https://www.abuseipdb.com/account/api
- **abuse.ch** (MalwareBazaar / ThreatFox / URLhaus): https://auth.abuse.ch/
- **AlienVault OTX**: https://otx.alienvault.com (sign up, go to API key in settings)

---

## Usage

```bash
# Auto-detect IOC type
python3 triage.py 1.1.1.1
python3 triage.py evil.com
python3 triage.py 44d88612fea8a8f36de82e1278abb02f
python3 triage.py https://evil.com/payload.exe

# Explicit type
python3 triage.py -t ip 45.33.32.156
python3 triage.py -t domain spywaresite.info
python3 triage.py -t hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
python3 triage.py -t url https://phishing.example.com/login
python3 triage.py -t file /path/to/suspicious.exe

# JSON output (for SIEM / automation)
python3 triage.py 1.1.1.1 -f json

# Save report to file (colors auto-disabled)
python3 triage.py evil.com -o report.txt

# Batch mode — one IOC per line
python3 triage.py --batch iocs.txt
python3 triage.py --batch iocs.txt -f json -o results.json

# Check which API keys are loaded
python3 triage.py --status

# Pass keys inline (overrides config and env vars)
python3 triage.py 1.1.1.1 --vt-key YOUR_KEY --abuseipdb-key YOUR_KEY
```

---

## OTX Pulse Feed

`otx_lookup.py` can also be run standalone to browse your AlienVault OTX subscribed pulse feed or query specific sections:

```bash
# Subscribed pulses
python3 otx_lookup.py pulses
python3 otx_lookup.py pulses --page 2

# IPv4 lookups
python3 otx_lookup.py ip 8.8.8.8                     # triage (general + reputation + malware + passive DNS)
python3 otx_lookup.py ip 8.8.8.8 --section geo        # single section
python3 otx_lookup.py ip 8.8.8.8 --all-sections       # all 7 sections

# Domain lookups
python3 otx_lookup.py domain evil.com
python3 otx_lookup.py domain evil.com --section whois
python3 otx_lookup.py domain evil.com --all-sections

# JSON output
python3 otx_lookup.py ip 8.8.8.8 -f json
```

---

## Sample Output

```
======================================================================
  MALWARE TRIAGE REPORT
======================================================================

[QUERY]
  IOC:       185.220.101.1
  Type:      ipv4
  Timestamp: 2026-04-19T10:32:11+00:00

[VERDICT] 🔴 MALICIOUS

[SUMMARY]
  Found in:  abuseipdb, virustotal, alienvault_otx
  AbuseIPDB: 97%
  OTX Pulses: 4
  Hostnames: 3 unique

[HOSTNAMES / PASSIVE DNS]  (3 unique)
  tor-exit.example.net                          [rdns, abuseipdb]
  node1.malicious-infra.com                     [virustotal]  (last: 2026-03-15)
  c2.badactor.net                               [alienvault_otx]  (last: 2026-02-01)

[SOURCE DETAILS]

  [ABUSEIPDB] ✓
    Abuse score: 97%
    Reports:    142

  [VIRUSTOTAL] ✓
    Detection:  8/90

  [ALIENVAULT_OTX] ✓
    OTX Pulses: 4
      - Tor Exit Node Activity
      - Known C2 Infrastructure
      - Malware Campaign Feb 2026
======================================================================
```

---

## File Structure

```
ioc-triage/
├── triage.py           # Main triage script — IP, domain, hash, URL lookups
├── otx_lookup.py       # AlienVault OTX standalone client (imported by triage.py)
├── config.json.example # API key template — copy to config.json and fill in
└── README.md
```

---

## Notes

- **WHOIS** requires `python-whois`: `pip install python-whois --break-system-packages`
- **Colors** are auto-enabled on TTY terminals and auto-disabled when piping output or using `-f json`
- **VT URL scanning** checks existing scan history only — does not auto-submit new URLs (keeps triage fast and avoids burning API quota)
- **Rate limiting** — a 0.3–0.5s delay is added between API calls per source to respect free tier limits
- `config.json` is in `.gitignore` — your keys will never be accidentally committed
