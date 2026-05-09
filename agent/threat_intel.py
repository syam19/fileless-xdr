"""
agent/threat_intel.py

Threat Intelligence & Indicators of Compromise (IoC) Engine
============================================================
- Maintains a local IoC database (IP addresses, domains, file hashes, process names)
- Matches live events against known malicious indicators
- Supports custom IoC feeds (JSON format)
- Auto-generates IoC entries from confirmed alerts
"""

import os
import json
import time
import hashlib
import logging
import re
from typing import Dict, List, Optional, Set
from pathlib import Path

logger = logging.getLogger("threat_intel")

ROOT = Path(__file__).resolve().parent.parent
IOC_DIR = ROOT / "threat_intel"
IOC_DIR.mkdir(exist_ok=True)

IOC_DB_PATH = IOC_DIR / "ioc_database.json"
CUSTOM_IOC_PATH = IOC_DIR / "custom_iocs.json"

# =====================================================================
# BUILT-IN IoC DATABASE
# =====================================================================

DEFAULT_IOCS = {
    "malicious_ips": [
        "10.0.0.1", "192.168.1.100", "172.16.0.99",
        # Common C2 test ranges
    ],
    "malicious_domains": [
        "evil.com", "malware.xyz", "c2server.net", "payload.download",
        "reverse-shell.io", "exploit-kit.ru",
    ],
    "malicious_hashes": {
        # SHA-256 of known malicious tools
        "mimikatz": "e3b0c44298fc1c149afbf4c8996fb924",
        "cobaltstrike": "d7a8fbb307d7809469ca9abcb0082e4f",
    },
    "suspicious_process_names": [
        "mimikatz", "lazagne", "bloodhound", "sharphound",
        "rubeus", "seatbelt", "winpeas", "linpeas",
        "pspy", "chisel", "ligolo", "sliver",
        "covenant", "empire", "metasploit", "msfvenom",
        "ncat", "socat", "netcat",
    ],
    "suspicious_paths": [
        "/tmp/.", "/dev/shm/", "/var/tmp/.",
        "C:\\Users\\Public\\", "C:\\ProgramData\\.",
        "\\AppData\\Local\\Temp\\",
    ],
    "yara_like_patterns": [
        # Command patterns that indicate active exploitation
        r"wget.*\|.*bash",           # Download and execute
        r"curl.*\|.*sh",             # Download and execute
        r"python.*-c.*import.*os",   # Python one-liner with os access
        r"base64.*-d.*\|.*bash",     # Base64 decode and execute
        r"/dev/tcp/\d+\.\d+",        # Bash reverse shell
        r"nc\s+-e\s+/bin",           # Netcat reverse shell
        r"mkfifo.*/tmp/",            # Named pipe for shell
    ],
}


def _init_ioc_db():
    """Initialize IoC database if it doesn't exist."""
    if not IOC_DB_PATH.exists():
        with open(IOC_DB_PATH, "w") as f:
            json.dump(DEFAULT_IOCS, f, indent=2)
        logger.info("IoC database initialized: %s", IOC_DB_PATH)


def load_iocs() -> Dict:
    """Load IoC database (built-in + custom)."""
    _init_ioc_db()

    with open(IOC_DB_PATH, "r") as f:
        iocs = json.load(f)

    # Merge custom IoCs if they exist
    if CUSTOM_IOC_PATH.exists():
        try:
            with open(CUSTOM_IOC_PATH, "r") as f:
                custom = json.load(f)
            for key, values in custom.items():
                if key in iocs and isinstance(iocs[key], list):
                    iocs[key] = list(set(iocs[key] + values))
                else:
                    iocs[key] = values
        except Exception:
            pass

    return iocs


# =====================================================================
# IoC MATCHING ENGINE
# =====================================================================

_IOC_CACHE = None

def _get_iocs() -> Dict:
    global _IOC_CACHE
    if _IOC_CACHE is None:
        _IOC_CACHE = load_iocs()
    return _IOC_CACHE


def match_iocs(evt: Dict) -> List[Dict]:
    """
    Match a normalized event against the IoC database.
    Returns list of matched indicators.
    """
    iocs = _get_iocs()
    matches = []

    cmdline = (evt.get("cmdline") or "").lower()
    image = (evt.get("image") or "").lower()

    # Check suspicious process names
    proc_name = os.path.basename(image).replace(".exe", "")
    for sus_proc in iocs.get("suspicious_process_names", []):
        if sus_proc in proc_name or sus_proc in cmdline:
            matches.append({
                "type": "suspicious_tool",
                "indicator": sus_proc,
                "severity": "critical",
                "description": f"Known offensive tool detected: {sus_proc}",
            })

    # Check malicious IPs in command line
    ip_pattern = re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
    found_ips = ip_pattern.findall(cmdline)
    for ip in found_ips:
        if ip in iocs.get("malicious_ips", []):
            matches.append({
                "type": "malicious_ip",
                "indicator": ip,
                "severity": "high",
                "description": f"Connection to known malicious IP: {ip}",
            })

    # Check malicious domains
    for domain in iocs.get("malicious_domains", []):
        if domain in cmdline:
            matches.append({
                "type": "malicious_domain",
                "indicator": domain,
                "severity": "high",
                "description": f"Reference to known malicious domain: {domain}",
            })

    # Check suspicious paths
    for path in iocs.get("suspicious_paths", []):
        if path.lower() in image:
            matches.append({
                "type": "suspicious_path",
                "indicator": path,
                "severity": "medium",
                "description": f"Execution from suspicious path: {path}",
            })

    # YARA-like pattern matching
    for pattern in iocs.get("yara_like_patterns", []):
        try:
            if re.search(pattern, cmdline):
                matches.append({
                    "type": "yara_pattern",
                    "indicator": pattern,
                    "severity": "high",
                    "description": f"Command matches exploitation pattern",
                })
        except re.error:
            pass

    return matches


def add_ioc_from_alert(alert: Dict):
    """
    Auto-generate IoC entries from confirmed critical alerts.
    This is threat intelligence feedback — confirmed attacks
    become future detection signatures.
    """
    if alert.get("severity") not in ("critical", "high"):
        return

    evt = alert.get("event", {})
    image = evt.get("image", "")

    if not image:
        return

    # Add to custom IoCs
    custom = {}
    if CUSTOM_IOC_PATH.exists():
        try:
            with open(CUSTOM_IOC_PATH, "r") as f:
                custom = json.load(f)
        except Exception:
            pass

    auto_procs = custom.setdefault("auto_detected_processes", [])
    if image not in auto_procs:
        auto_procs.append(image)

    with open(CUSTOM_IOC_PATH, "w") as f:
        json.dump(custom, f, indent=2)

    # Invalidate cache
    global _IOC_CACHE
    _IOC_CACHE = None
