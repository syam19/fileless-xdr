"""
agent/actions.py

Enterprise-grade mitigation & forensics for Fileless-XDR.
- Real /proc/<pid>/maps and /proc/<pid>/status capture on Linux
- RWX memory region content extraction
- Forensic artifact hashing (SHA-256)
- Process kill with pre-kill data collection
- File quarantine with integrity verification
- Comprehensive action logging
"""

import os
import json
import time
import logging
import shutil
import hashlib
import platform
from typing import Dict, Optional
from pathlib import Path

try:
    import psutil
except Exception:
    psutil = None

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALERTS_DIR = os.path.join(ROOT, "alerts")
LOG_DIR = os.path.join(ROOT, "logs")
FORENSICS_DIR = os.path.join(ROOT, "forensics")
QUARANTINE_DIR = os.path.join(FORENSICS_DIR, "quarantine")

os.makedirs(ALERTS_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(FORENSICS_DIR, exist_ok=True)
os.makedirs(QUARANTINE_DIR, exist_ok=True)

LOGFILE = os.path.join(LOG_DIR, "actions.log")
logging.basicConfig(
    filename=LOGFILE,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

IS_LINUX = platform.system().lower() == "linux"

# -------------------------
# SAFETY GUARDS — prevent killing desktop/system processes
# -------------------------

_SELF_PID = os.getpid()
_SELF_PPID = os.getppid()

# PIDs that must NEVER be touched
PROTECTED_LOW_PID = 100  # Never act on PIDs < 100

# Process names that must NEVER be killed/frozen
PROTECTED_PROCESS_NAMES = {
    # Display servers
    "xorg", "x", "xwayland", "wayland", "weston", "sway", "hyprland",
    # Desktop environments
    "gnome-shell", "plasmashell", "kwin", "mutter", "cinnamon",
    "xfwm4", "marco", "openbox", "i3",
    # Display managers
    "gdm", "sddm", "lightdm", "lxdm",
    # Session managers
    "gnome-session", "dbus-daemon", "systemd", "init",
    # Browsers (user's dashboard)
    "firefox", "chrome", "chromium", "brave",
    # Audio/network
    "pulseaudio", "pipewire", "networkmanager",
}

# DRY_RUN mode: if True, log actions but don't actually send signals
DRY_RUN = True  # DEFAULT: safe mode — no actual kills/freezes


def _is_safe_to_act(pid: int) -> bool:
    """
    Safety check: returns False if the PID should NEVER be acted upon.
    This prevents the agent from freezing/killing the desktop.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False

    # Never act on our own process
    if pid == _SELF_PID or pid == _SELF_PPID:
        logging.warning("BLOCKED: attempted to act on self PID %d", pid)
        return False

    # Never act on low PIDs (kernel, init, etc.)
    if pid < PROTECTED_LOW_PID:
        logging.warning("BLOCKED: attempted to act on system PID %d", pid)
        return False

    # Check process name against protected list
    try:
        name = ""
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("Name:"):
                    name = line.split(":", 1)[1].strip().lower()
                    break
        if name in PROTECTED_PROCESS_NAMES:
            logging.warning("BLOCKED: attempted to act on protected process '%s' (PID %d)", name, pid)
            return False
    except (FileNotFoundError, PermissionError):
        pass

    return True


# -------------------------
# Internal helpers
# -------------------------

def _append_action(alert_path: str, action: str, meta: dict):
    try:
        with open(alert_path, "r+", encoding="utf-8") as f:
            data = json.load(f)
            acts = data.setdefault("actions", {}).setdefault("executed", [])
            acts.append({
                "action": action,
                "meta": meta,
                "ts": int(time.time())
            })
            f.seek(0)
            json.dump(data, f, indent=2)
            f.truncate()
    except Exception:
        logging.exception("Failed to append action")


def _sha256_file(path: str) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "hash_failed"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -------------------------
# REAL MEMORY FORENSICS
# -------------------------

def capture_proc_maps(pid: int) -> Optional[str]:
    """
    Capture /proc/<pid>/maps on Linux for real memory layout forensics.
    Returns path to saved artifact.
    """
    if not IS_LINUX:
        return None

    maps_path = f"/proc/{pid}/maps"
    if not os.path.exists(maps_path):
        logging.warning("Process maps not found: %s", maps_path)
        return None

    try:
        with open(maps_path, "r") as f:
            maps_content = f.read()

        artifact_path = os.path.join(
            FORENSICS_DIR, f"pid_{pid}_maps_{int(time.time())}.txt"
        )
        with open(artifact_path, "w") as f:
            f.write(f"=== MEMORY MAP SNAPSHOT: PID {pid} ===\n")
            f.write(f"=== Captured: {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n\n")
            f.write(maps_content)

        logging.info("proc_maps_captured pid=%d path=%s", pid, artifact_path)
        return artifact_path
    except PermissionError:
        logging.warning("Permission denied reading /proc/%d/maps", pid)
        return None
    except Exception:
        logging.exception("Failed to capture proc maps for pid %d", pid)
        return None


def capture_proc_status(pid: int) -> Optional[str]:
    """
    Capture /proc/<pid>/status for process metadata.
    """
    if not IS_LINUX:
        return None

    status_path = f"/proc/{pid}/status"
    if not os.path.exists(status_path):
        return None

    try:
        with open(status_path, "r") as f:
            status_content = f.read()

        artifact_path = os.path.join(
            FORENSICS_DIR, f"pid_{pid}_status_{int(time.time())}.txt"
        )
        with open(artifact_path, "w") as f:
            f.write(f"=== PROCESS STATUS: PID {pid} ===\n")
            f.write(f"=== Captured: {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n\n")
            f.write(status_content)

        logging.info("proc_status_captured pid=%d", pid)
        return artifact_path
    except Exception:
        logging.exception("Failed to capture proc status for pid %d", pid)
        return None


def find_rwx_regions(pid: int) -> list:
    """
    Parse /proc/<pid>/maps to find RWX (read-write-execute) memory regions.
    These are strong indicators of code injection.
    """
    if not IS_LINUX:
        return []

    maps_path = f"/proc/{pid}/maps"
    rwx_regions = []

    try:
        with open(maps_path, "r") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2:
                    perms = parts[1]
                    if "rwx" in perms:
                        addr_range = parts[0]
                        pathname = parts[-1] if len(parts) >= 6 else "[anon]"
                        rwx_regions.append({
                            "address_range": addr_range,
                            "permissions": perms,
                            "pathname": pathname,
                        })
    except Exception:
        pass

    return rwx_regions


def capture_rwx_region_content(pid: int, addr_start: int, size: int = 4096) -> Optional[bytes]:
    """
    Read content from a process's memory at a specific address.
    Used for shellcode extraction from RWX regions.
    """
    if not IS_LINUX:
        return None

    mem_path = f"/proc/{pid}/mem"
    try:
        with open(mem_path, "rb") as f:
            f.seek(addr_start)
            content = f.read(min(size, 4096))  # Cap at 4KB for safety
        return content
    except Exception:
        return None


# -------------------------
# FORENSICS (ENHANCED)
# -------------------------

def perform_forensics(alert: Dict) -> str:
    """
    Create forensic artifact — depth depends on severity.

    High/Critical alerts get FULL forensics:
      - Process memory maps (/proc/<pid>/maps)
      - Process status (/proc/<pid>/status)
      - RWX region analysis
      - SHA-256 integrity hash

    Medium/Low alerts get LIGHTWEIGHT forensics:
      - Alert summary only (no expensive /proc reads)

    This tiered approach prevents I/O storms from routine detections
    while preserving full forensics for confirmed threats.
    """
    incident_id = alert.get("incident_id", f"incident_{int(time.time())}")
    pid = alert.get("event", {}).get("pid")
    severity = alert.get("severity", "info")

    # Base forensic artifact
    artifact_path = os.path.join(FORENSICS_DIR, f"{incident_id}_forensics.txt")

    forensic_data = {
        "header": "FILELESS-XDR FORENSICS SNAPSHOT",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "incident_id": incident_id,
        "alert_summary": {
            "severity": severity,
            "score": alert.get("score"),
            "reasons": alert.get("reasons"),
        },
    }

    # FULL forensics only for high/critical (expensive /proc reads)
    if severity in ("critical", "high") and pid and IS_LINUX:
        # Capture proc maps
        maps_artifact = capture_proc_maps(pid)
        if maps_artifact:
            forensic_data["proc_maps_artifact"] = maps_artifact

        # Capture proc status
        status_artifact = capture_proc_status(pid)
        if status_artifact:
            forensic_data["proc_status_artifact"] = status_artifact

        # Find RWX regions
        rwx = find_rwx_regions(pid)
        if rwx:
            forensic_data["rwx_regions_detected"] = rwx
            forensic_data["rwx_region_count"] = len(rwx)

    # Write main artifact
    with open(artifact_path, "w", encoding="utf-8") as f:
        f.write("=== FILELESS-XDR FORENSICS SNAPSHOT ===\n")
        f.write(json.dumps(forensic_data, indent=2))
        f.write("\n\n=== FULL ALERT DATA ===\n")
        f.write(json.dumps(alert, indent=2, default=str))

    # Compute integrity hash
    artifact_hash = _sha256_file(artifact_path)
    forensic_data["artifact_hash_sha256"] = artifact_hash

    # Write hash sidecar
    with open(artifact_path + ".sha256", "w") as f:
        f.write(f"{artifact_hash}  {os.path.basename(artifact_path)}\n")

    logging.info("forensics_collected %s hash=%s", artifact_path, artifact_hash[:16])
    return artifact_path


# -------------------------
# PROCESS ACTIONS
# -------------------------

def kill_process(pid: int) -> bool:
    """Kill a process with pre-kill forensic data collection."""
    if not _is_safe_to_act(pid):
        return False
    if DRY_RUN:
        logging.info("DRY_RUN: would kill pid=%d (safe mode)", pid)
        return True  # Report success but don't actually kill
    if psutil is None:
        logging.error("psutil not available — cannot kill process")
        return False
    try:
        # Collect forensic data before killing
        if IS_LINUX:
            capture_proc_maps(pid)
            capture_proc_status(pid)

        p = psutil.Process(int(pid))
        p.terminate()
        p.wait(timeout=5)
        logging.info("process_killed pid=%d", pid)
        return True
    except psutil.NoSuchProcess:
        logging.warning("Process %d does not exist", pid)
        return False
    except psutil.AccessDenied:
        logging.warning("Access denied killing process %d", pid)
        return False
    except Exception:
        logging.exception("kill_process failed pid=%d", pid)
        return False


def dump_memory_snapshot(pid: int) -> str:
    """
    Dump real process memory information.
    On Linux: captures /proc/pid/maps + status + RWX regions.
    On other OS: creates simulated dump.
    """
    dump_dir = os.path.join(FORENSICS_DIR, f"pid_{pid}_dump_{int(time.time())}")
    os.makedirs(dump_dir, exist_ok=True)

    if IS_LINUX:
        # Capture real data
        maps_path = capture_proc_maps(pid)
        status_path = capture_proc_status(pid)
        rwx = find_rwx_regions(pid)

        # Write summary
        summary_path = os.path.join(dump_dir, "summary.json")
        with open(summary_path, "w") as f:
            json.dump({
                "pid": pid,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "maps_artifact": maps_path,
                "status_artifact": status_path,
                "rwx_regions": rwx,
                "rwx_count": len(rwx),
            }, f, indent=2)

        # Copy artifacts into dump directory
        for src in [maps_path, status_path]:
            if src and os.path.exists(src):
                shutil.copy2(src, dump_dir)
    else:
        # Simulated dump for non-Linux
        summary_path = os.path.join(dump_dir, "summary.txt")
        with open(summary_path, "w") as f:
            f.write(f"Memory dump for PID {pid} (simulated - non-Linux)\n")
            f.write(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")

    logging.info("memory_dump_created pid=%d path=%s", pid, dump_dir)
    return dump_dir


def quarantine_file(path: str) -> bool:
    """Quarantine a file with integrity hash verification."""
    if not os.path.exists(path):
        return False

    # Hash before move
    pre_hash = _sha256_file(path)

    dest = os.path.join(QUARANTINE_DIR, os.path.basename(path))
    shutil.move(path, dest)

    # Verify integrity
    post_hash = _sha256_file(dest)

    # Write manifest
    manifest_path = dest + ".manifest.json"
    with open(manifest_path, "w") as f:
        json.dump({
            "original_path": path,
            "quarantine_path": dest,
            "sha256_before": pre_hash,
            "sha256_after": post_hash,
            "integrity_verified": pre_hash == post_hash,
            "quarantined_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }, f, indent=2)

    logging.info("file_quarantined path=%s hash=%s", dest, post_hash[:16])
    return True


# -------------------------
# KERNEL-LEVEL MITIGATION
# -------------------------

def freeze_process_cgroup(pid: int) -> bool:
    """
    Freeze a process using Linux cgroup v2 freezer.
    This is a kernel-level containment mechanism that suspends
    all threads in the process without killing it, preserving
    forensic state.
    """
    if not _is_safe_to_act(pid):
        return False
    if DRY_RUN:
        logging.info("DRY_RUN: would freeze pid=%d (safe mode)", pid)
        return True
    if not IS_LINUX:
        logging.warning("cgroup freeze only available on Linux")
        return False

    try:
        # Try cgroup v2 first
        cgroup_path = f"/proc/{pid}/cgroup"
        if not os.path.exists(cgroup_path):
            logging.warning("Process %d cgroup not found", pid)
            return False

        with open(cgroup_path, "r") as f:
            cgroup_content = f.read()

        # Parse cgroup path
        for line in cgroup_content.strip().split("\n"):
            parts = line.split(":")
            if len(parts) >= 3:
                cgroup_dir = parts[2].strip()
                freeze_path = f"/sys/fs/cgroup{cgroup_dir}/cgroup.freeze"

                if os.path.exists(freeze_path):
                    with open(freeze_path, "w") as f:
                        f.write("1")
                    logging.info("process_frozen_cgroup pid=%d path=%s", pid, freeze_path)
                    return True

        # Fallback: try sending SIGSTOP (kernel signal)
        return send_kernel_signal(pid, 19)  # SIGSTOP = 19

    except PermissionError:
        logging.warning("Permission denied for cgroup freeze pid=%d — falling back to SIGSTOP", pid)
        return send_kernel_signal(pid, 19)
    except Exception:
        logging.exception("cgroup freeze failed pid=%d", pid)
        return False


def send_kernel_signal(pid: int, signal: int = 9) -> bool:
    """
    Send a signal to a process using os.kill() — a direct kernel syscall.
    This is kernel-level mitigation via the kill(2) system call.

    Common signals:
      9  = SIGKILL (force kill, cannot be caught)
      19 = SIGSTOP (freeze process, cannot be caught)
      15 = SIGTERM (graceful termination)
    """
    if not _is_safe_to_act(pid):
        return False
    if DRY_RUN:
        signal_names = {9: "SIGKILL", 15: "SIGTERM", 19: "SIGSTOP"}
        sig_name = signal_names.get(signal, f"signal({signal})")
        logging.info("DRY_RUN: would send %s to pid=%d (safe mode)", sig_name, pid)
        return True
    try:
        os.kill(int(pid), signal)
        signal_names = {9: "SIGKILL", 15: "SIGTERM", 19: "SIGSTOP"}
        sig_name = signal_names.get(signal, f"signal({signal})")
        logging.info("kernel_signal_sent pid=%d signal=%s", pid, sig_name)
        return True
    except ProcessLookupError:
        logging.warning("Process %d not found for signal", pid)
        return False
    except PermissionError:
        logging.warning("Permission denied sending signal to pid=%d", pid)
        return False
    except Exception:
        logging.exception("kernel signal failed pid=%d", pid)
        return False


def apply_seccomp_profile(pid: int) -> dict:
    """
    Generate a seccomp profile to restrict dangerous syscalls for a process.
    This creates a seccomp BPF filter specification that can be applied
    via external tooling (e.g., seccomp-bpf, docker security profile).

    Returns the profile as a dict for logging/export.
    """
    profile = {
        "pid": pid,
        "type": "seccomp-bpf",
        "default_action": "SCMP_ACT_ALLOW",
        "blocked_syscalls": [
            {"name": "ptrace", "action": "SCMP_ACT_KILL_PROCESS", "reason": "prevent_injection"},
            {"name": "process_vm_writev", "action": "SCMP_ACT_KILL_PROCESS", "reason": "prevent_injection"},
            {"name": "process_vm_readv", "action": "SCMP_ACT_KILL_PROCESS", "reason": "prevent_memory_read"},
            {"name": "memfd_create", "action": "SCMP_ACT_KILL_PROCESS", "reason": "prevent_fileless_exec"},
            {"name": "mprotect", "action": "SCMP_ACT_ERRNO", "reason": "restrict_rwx_memory"},
            {"name": "execveat", "action": "SCMP_ACT_KILL_PROCESS", "reason": "prevent_fileless_exec"},
        ],
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    # Save profile to forensics
    profile_path = os.path.join(FORENSICS_DIR, f"seccomp_pid_{pid}_{int(time.time())}.json")
    with open(profile_path, "w") as f:
        json.dump(profile, f, indent=2)

    logging.info("seccomp_profile_generated pid=%d path=%s", pid, profile_path)
    return {"ok": True, "path": profile_path, "profile": profile}


def kernel_mitigate(pid: int, level: str = "freeze") -> dict:
    """
    Unified kernel-level mitigation dispatcher.

    Levels:
      - 'freeze': SIGSTOP / cgroup freeze (preserve for forensics)
      - 'kill': SIGKILL (immediate termination)
      - 'contain': freeze + seccomp profile + forensic capture
    """
    result = {"pid": pid, "level": level, "actions": []}

    # Always capture forensics first
    if IS_LINUX:
        maps = capture_proc_maps(pid)
        status = capture_proc_status(pid)
        if maps:
            result["actions"].append({"type": "forensic_capture", "artifact": maps})
        if status:
            result["actions"].append({"type": "forensic_capture", "artifact": status})

    if level == "freeze":
        ok = freeze_process_cgroup(pid)
        result["actions"].append({"type": "cgroup_freeze", "ok": ok})
        result["ok"] = ok

    elif level == "kill":
        ok = send_kernel_signal(pid, 9)  # SIGKILL
        result["actions"].append({"type": "kernel_sigkill", "ok": ok})
        result["ok"] = ok

    elif level == "contain":
        # Step 1: Freeze
        freeze_ok = freeze_process_cgroup(pid)
        result["actions"].append({"type": "cgroup_freeze", "ok": freeze_ok})

        # Step 2: Generate seccomp profile
        seccomp = apply_seccomp_profile(pid)
        result["actions"].append({"type": "seccomp_profile", "ok": seccomp.get("ok"), "path": seccomp.get("path")})

        # Step 3: Capture full memory dump
        dump_path = dump_memory_snapshot(pid)
        result["actions"].append({"type": "memory_dump", "path": dump_path})

        result["ok"] = freeze_ok

    else:
        result["ok"] = False
        result["error"] = f"Unknown mitigation level: {level}"

    logging.info("kernel_mitigate pid=%d level=%s ok=%s", pid, level, result.get("ok"))
    return result


# -------------------------
# NOTIFY (PLACEHOLDER)
# -------------------------

def notify(alert: Dict):
    logging.info("alert_notified %s", alert.get("incident_id"))


# -------------------------
# ACTION DISPATCHER
# -------------------------

def execute_action(action: str, alert_path: str, params: dict) -> dict:
    with open(alert_path, "r", encoding="utf-8") as f:
        alert = json.load(f)

    result = {"action": action, "ok": False}

    if action == "forensics":
        p = perform_forensics(alert)
        result["ok"] = True
        result["path"] = p
        _append_action(alert_path, "forensics", {"path": p})

    elif action == "dump_memory":
        pid = params.get("pid")
        p = dump_memory_snapshot(pid)
        result["ok"] = True
        result["path"] = p
        _append_action(alert_path, "dump_memory", {"pid": pid})

    elif action == "kill":
        pid = params.get("pid")
        ok = kill_process(pid)
        result["ok"] = ok
        _append_action(alert_path, "kill", {"pid": pid, "ok": ok})

    elif action == "kernel_kill":
        pid = params.get("pid")
        ok = send_kernel_signal(pid, 9)
        result["ok"] = ok
        _append_action(alert_path, "kernel_kill", {"pid": pid, "ok": ok})

    elif action == "freeze":
        pid = params.get("pid")
        ok = freeze_process_cgroup(pid)
        result["ok"] = ok
        _append_action(alert_path, "freeze", {"pid": pid, "ok": ok})

    elif action == "contain":
        pid = params.get("pid")
        r = kernel_mitigate(pid, level="contain")
        result["ok"] = r.get("ok", False)
        result["mitigation"] = r
        _append_action(alert_path, "contain", r)

    elif action == "seccomp":
        pid = params.get("pid")
        r = apply_seccomp_profile(pid)
        result["ok"] = r.get("ok", False)
        result["profile"] = r
        _append_action(alert_path, "seccomp", r)

    elif action == "quarantine":
        path = params.get("path")
        ok = quarantine_file(path)
        result["ok"] = ok
        _append_action(alert_path, "quarantine", {"path": path})

    elif action == "ack":
        _append_action(alert_path, "ack", {})
        result["ok"] = True

    notify(alert)
    return result

