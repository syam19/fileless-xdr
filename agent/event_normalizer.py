#!/usr/bin/env python3
"""
Enterprise Event Normalizer
---------------------------
Converts OS-specific raw events into a canonical schema
consumed by the rule engine and ML models.

OS Detection: Infers source OS from event fields (image path, cmdline)
rather than relying on platform.system(), so cross-platform
events (e.g., Windows events simulated on Linux) are
handled correctly.

Supports:
  - Linux kernel events (eBPF, simulated)
  - Windows PowerShell / ETW events
  - Injection, privilege escalation, persistence signals
  - Entropy analysis on command lines
"""

import math
import platform
import time
import re

HOST_OS = platform.system().lower()


# =====================================================================
# OS DETECTION FROM EVENT CONTENT
# =====================================================================

def _detect_event_os(evt: dict) -> str:
    """
    Detect the source OS of an event from its content, NOT from the host OS.
    This is critical for cross-platform detection (e.g., analyzing Windows
    events on a Linux host, or vice versa).
    """
    image = (evt.get("image") or "").lower()
    cmdline = (evt.get("cmdline") or "").lower()
    parent = (evt.get("parent_image") or "").lower()
    source = (evt.get("source") or "").lower()

    # Explicit source field
    if source in ("windows", "win32", "powershell", "etw"):
        return "windows"
    if source in ("linux", "ebpf", "bpf"):
        return "linux"

    # Windows indicators: drive letters, backslash paths, .exe/.dll extensions
    win_indicators = [
        "c:\\", "c:/", "d:\\", "\\windows\\", "\\system32\\",
        ".exe", ".dll", "\\program files\\", "\\users\\",
        "\\appdata\\", "\\temp\\",
    ]
    if any(ind in image for ind in win_indicators) or any(ind in parent for ind in win_indicators):
        return "windows"

    # Windows command patterns
    win_cmd_patterns = [
        "powershell", "pwsh", "cmd.exe", "wmic", "rundll32",
        "mshta", "regsvr32", "certutil", "bitsadmin", "schtasks",
        "reg add", "msiexec", "cmstp",
    ]
    if any(p in cmdline for p in win_cmd_patterns):
        return "windows"

    # Linux indicators: forward-slash paths, common Linux dirs
    linux_indicators = [
        "/usr/", "/bin/", "/sbin/", "/tmp/", "/dev/",
        "/proc/", "/etc/", "/var/", "/home/", "/opt/",
    ]
    if any(ind in image for ind in linux_indicators) or any(ind in parent for ind in linux_indicators):
        return "linux"

    # Default to host OS if we can't determine
    return HOST_OS


# =====================================================================
# DETECTION PATTERNS
# =====================================================================

LOLBIN_WINDOWS = [
    "powershell", "pwsh", "wmic", "rundll32", "mshta",
    "certutil", "bitsadmin", "regsvr32", "msiexec", "cmstp",
]

LOLBIN_LINUX = [
    "curl", "wget", "python", "python3", "perl", "ruby",
    "php", "nc", "ncat", "socat", "bash -c", "sh -c",
]

PERSISTENCE_PATTERNS_WINDOWS = [
    "run\\", "runonce", "schtasks", "wmic startup",
    "\\currentversion\\run",
]

PERSISTENCE_PATTERNS_LINUX = [
    "crontab", "rc.local", "systemctl enable", "init.d",
    ".bashrc", ".profile", "/etc/cron",
]

INJECTION_PATTERNS = [
    "ptrace", "process_vm_writev", "memfd_create",
    "writeprocessmemory", "createremotethread",
    "virtualallocex", "dlopen", "/proc/", "inject",
    "shellcode", "ntcreatethread",
]

PRIVESC_PATTERNS = [
    "sudo ", "su -", "pkexec", "chmod u+s", "chmod 4755",
    "chown root", "setuid", "doas", "cve-",
    "runas", "icacls", "takeown",
]


def _entropy(s: str) -> float:
    """Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def normalize_event(evt: dict) -> dict:
    """
    Convert raw kernel / PowerShell events into detection-ready events.
    Produces a canonical schema with signals for all attack categories.

    OS detection is inferred from event content (image path, cmdline)
    so that cross-platform events are handled correctly regardless of
    the host operating system.
    """
    if not isinstance(evt, dict):
        return {}

    # Detect event OS from content, NOT host OS
    event_os = _detect_event_os(evt)

    cmd = (evt.get("cmdline") or "").lower()
    image = (evt.get("image") or "").lower()
    parent = (evt.get("parent_image") or "").lower()
    syscall = (evt.get("syscall") or "").lower()

    normalized = {
        "timestamp": evt.get("timestamp", time.time()),
        "pid": evt.get("pid"),
        "ppid": evt.get("ppid"),
        "uid": evt.get("uid"),
        "image": evt.get("image"),
        "cmdline": evt.get("cmdline", ""),
        "parent_image": evt.get("parent_image", ""),
        "source": evt.get("source", event_os),
        "event_os": event_os,
        "type": evt.get("type", "proc"),
        "syscall": evt.get("syscall", ""),
        "dll_path": evt.get("dll_path", ""),
        "target_pid": evt.get("target_pid", 0),
    }

    # -------------------------------------------------
    # MEMORY SIGNALS (Cross-Platform)
    # -------------------------------------------------
    rwx = int(evt.get("rwx_regions", 0) or 0)
    unbacked = int(evt.get("unbacked_exec_pages", 0) or 0)

    normalized["rwx_regions"] = rwx
    normalized["unbacked_exec_pages"] = unbacked

    if rwx > 0 and unbacked > 0:
        normalized["fileless"] = True

    # -------------------------------------------------
    # ENCODED COMMAND DETECTION (Windows-centric but
    # also catches base64 on Linux)
    # -------------------------------------------------
    normalized["encoded"] = any(p in cmd for p in [
        "-enc", "encodedcommand", "-e iex", "-e new-object",
        "base64 -d", "base64 --decode",
    ])

    # -------------------------------------------------
    # LOLBins DETECTION (cross-platform)
    # -------------------------------------------------
    all_lolbins = LOLBIN_WINDOWS + LOLBIN_LINUX
    normalized["lolbins"] = any(x in cmd for x in all_lolbins)

    # -------------------------------------------------
    # NETWORK DOWNLOAD DETECTION
    # -------------------------------------------------
    normalized["net_download"] = any(x in cmd for x in [
        "http://", "https://", "wget", "curl",
        "downloadstring", "downloadfile", "invoke-webrequest",
        "bitsadmin", "certutil -urlcache",
    ])

    # -------------------------------------------------
    # WMI EXECUTION
    # -------------------------------------------------
    normalized["wmi_exec"] = "wmic" in cmd or "win32_process" in cmd

    # -------------------------------------------------
    # PERSISTENCE DETECTION (OS-aware)
    # -------------------------------------------------
    all_persistence = PERSISTENCE_PATTERNS_WINDOWS + PERSISTENCE_PATTERNS_LINUX
    normalized["persistence"] = any(p in cmd for p in all_persistence)

    # -------------------------------------------------
    # SCRIPT HOST
    # -------------------------------------------------
    normalized["script_host"] = any(x in cmd for x in [
        "powershell", "pwsh", "cscript", "wscript",
        "python -c", "python3 -c", "perl -e", "ruby -e",
    ])

    # -------------------------------------------------
    # INJECTION SIGNALS
    # -------------------------------------------------
    normalized["injection_signal"] = (
        any(p in cmd for p in INJECTION_PATTERNS) or
        syscall in ["ptrace", "process_vm_writev", "memfd_create", "mprotect"]
    )

    # -------------------------------------------------
    # PRIVILEGE ESCALATION SIGNALS
    # -------------------------------------------------
    normalized["privesc_signal"] = (
        any(p in cmd for p in PRIVESC_PATTERNS) or
        syscall in ["setuid", "setgid"]
    )

    # -------------------------------------------------
    # ENTROPY ANALYSIS
    # -------------------------------------------------
    normalized["cmdline_entropy"] = round(_entropy(cmd), 4)

    # -------------------------------------------------
    # EXEC-FROM-TEMP (OS-aware paths)
    # -------------------------------------------------
    normalized["exec_from_tmp"] = (
        image.startswith("/tmp") or
        image.startswith("/dev/shm") or
        "/proc/self/fd" in image or
        "\\temp\\" in image or
        "\\tmp\\" in image or
        "c:\\users\\public\\" in image
    )

    # -------------------------------------------------
    # NETWORK / FILE ACTIVITY (if provided)
    # -------------------------------------------------
    normalized["net_connections"] = int(evt.get("net_connections", 0) or 0)
    normalized["file_writes"] = int(evt.get("file_writes", 0) or 0)

    return normalized
