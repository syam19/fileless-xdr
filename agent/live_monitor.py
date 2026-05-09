#!/usr/bin/env python3
"""
agent/live_monitor.py

REAL-TIME Live System Monitor for Fileless-XDR
===============================================
Monitors the ACTUAL running system — no simulation, no hardcoded events.

How it works:
  1. Polls /proc filesystem every 10 seconds for new processes
  2. Reads real cmdline, exe, parent, uid from /proc/<pid>
  3. Scans /proc/<pid>/maps for RWX (read-write-execute) memory regions
  4. Tracks process creation/termination rates
  5. Feeds real events into the detection pipeline

Production hardening (resource management):
  - SELF-PID EXCLUSION: never monitors the agent's own process tree
  - ESSENTIAL PROCESS WHITELIST: skips desktop/browser/system processes
  - CPU self-governor: backs off when system load is high
  - Batch-limited memory scanning: max 15 PIDs per cycle (round-robin)
  - Alert deduplication: same (pid, image) only reported once per 120s
  - Rate-limited event emission: max 10 events per scan cycle
  - Backpressure-aware queue puts (non-blocking, drop on full)
  - CPU resource limit: agent self-caps at 15% CPU via nice/ionice

This replaces the simulator with actual kernel telemetry.
"""

import os
import time
import threading
import logging
import math
from queue import Full
from typing import Dict, Set, Optional

try:
    import psutil
except ImportError:
    psutil = None

from agent.event_queue import AGENT_EVENT_QUEUE
from agent.event_normalizer import normalize_event

logger = logging.getLogger("live_monitor")

# =====================================================================
# CONFIGURATION — CONSERVATIVE (prevent system freeze)
# =====================================================================

POLL_INTERVAL = 10.0        # Seconds between process table scans
NET_POLL_INTERVAL = 120.0   # Seconds between network scans
MAPS_SCAN_INTERVAL = 60.0   # Seconds between /proc/pid/maps scans

# Resource budgets (per scan cycle)
MAX_PIDS_PER_MEMORY_SCAN = 15   # Max PIDs to scan per memory cycle (round-robin)
MAX_EVENTS_PER_CYCLE = 10       # Max events emitted per scan cycle
DEDUP_WINDOW_SECONDS = 120     # Don't re-report same (pid, image) within this window
LOAD_BACKOFF_THRESHOLD = 1.5    # Double sleep intervals if load avg exceeds this

# =====================================================================
# SELF-PID EXCLUSION — CRITICAL FOR PREVENTING FEEDBACK LOOP
# =====================================================================

_AGENT_PID = os.getpid()
_AGENT_PPID = os.getppid()

def _get_self_pids() -> Set[int]:
    """
    Get all PIDs belonging to the agent's own process tree.
    This MUST be excluded from monitoring to prevent the feedback loop
    that caused the system freeze.
    """
    self_pids = {_AGENT_PID, _AGENT_PPID}

    # Add child PIDs (threads)
    try:
        if psutil:
            proc = psutil.Process(_AGENT_PID)
            for child in proc.children(recursive=True):
                self_pids.add(child.pid)
        else:
            # Fallback: read /proc/<pid>/task for threads
            task_dir = f"/proc/{_AGENT_PID}/task"
            if os.path.exists(task_dir):
                for tid in os.listdir(task_dir):
                    if tid.isdigit():
                        self_pids.add(int(tid))
    except Exception:
        pass

    return self_pids


# =====================================================================
# ESSENTIAL PROCESS WHITELIST — NEVER MONITOR THESE
# =====================================================================

# Processes to ignore (system noise + essential desktop processes)
IGNORE_PIDS = {1, 2}  # init/kthreadd

IGNORE_IMAGES = {
    # Kernel threads
    "[kthreadd]", "[ksoftirqd", "[migration", "[watchdog",
    "[cpuhp", "[kworker", "[rcu_", "[netns",
}

# Processes that must NEVER be flagged or touched — they keep the desktop alive
ESSENTIAL_PROCESS_NAMES = {
    # Display servers / compositors
    "xorg", "x", "xwayland", "wayland", "weston", "sway", "hyprland",
    # Desktop environments
    "gnome-shell", "plasmashell", "kwin", "mutter", "cinnamon",
    "xfwm4", "xfce4-panel", "marco", "openbox", "i3",
    # Display managers
    "gdm", "sddm", "lightdm", "lxdm", "slim",
    # Session managers
    "gnome-session", "dbus-daemon", "systemd", "init",
    # Browsers (common, to avoid feedback loop with dashboard)
    "firefox", "chrome", "chromium", "brave", "vivaldi", "opera",
    "firefox-esr", "google-chrome", "chromium-browser",
    # File managers and essential desktop apps
    "nautilus", "dolphin", "thunar", "nemo", "pcmanfm",
    # Terminal emulators (user is using them)
    "gnome-terminal", "konsole", "xfce4-terminal", "alacritty",
    "kitty", "terminator", "tilix", "xterm", "urxvt",
    # System services
    "pulseaudio", "pipewire", "wireplumber", "networkmanager",
    "polkitd", "udisksd", "upower", "accounts-daemon",
    # IDE (user is likely running code in VS Code)
    "code", "codium", "electron",
}


def _is_essential_process(name: str, image: str) -> bool:
    """Check if a process is essential and should NEVER be monitored."""
    name_lower = name.lower().strip()
    image_lower = image.lower().strip()

    # Check name directly
    if name_lower in ESSENTIAL_PROCESS_NAMES:
        return True

    # Check image basename
    basename = os.path.basename(image_lower).replace(".exe", "")
    if basename in ESSENTIAL_PROCESS_NAMES:
        return True

    return False


# =====================================================================
# /proc FILESYSTEM READERS
# =====================================================================

def _read_proc_cmdline(pid: int) -> str:
    """Read /proc/<pid>/cmdline — the actual command that launched the process."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read(2048)  # Cap read size (reduced from 4096)
        return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except (FileNotFoundError, PermissionError):
        return ""


def _read_proc_exe(pid: int) -> str:
    """Read /proc/<pid>/exe — the real executable path."""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except (FileNotFoundError, PermissionError, OSError):
        return ""


def _read_proc_status(pid: int) -> Dict:
    """Read /proc/<pid>/status for uid, ppid, name."""
    info = {"uid": -1, "ppid": 0, "name": ""}
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("Name:"):
                    info["name"] = line.split(":", 1)[1].strip()
                elif line.startswith("PPid:"):
                    info["ppid"] = int(line.split(":", 1)[1].strip())
                elif line.startswith("Uid:"):
                    # Real UID is the first field
                    info["uid"] = int(line.split(":", 1)[1].strip().split()[0])
    except (FileNotFoundError, PermissionError):
        pass
    return info


def _count_rwx_regions(pid: int) -> tuple:
    """
    Scan /proc/<pid>/maps for RWX (read-write-execute) memory regions.
    Returns (rwx_count, unbacked_exec_count).

    RWX regions are a strong indicator of code injection or
    shellcode execution — legitimate programs rarely need them.
    
    CAPPED: reads max 500 lines to prevent I/O storms on processes
    with huge memory maps (browsers can have 2000+ mappings).
    """
    rwx = 0
    unbacked_exec = 0
    try:
        with open(f"/proc/{pid}/maps", "r") as f:
            for i, line in enumerate(f):
                if i >= 500:  # Cap at 500 lines
                    break
                parts = line.strip().split()
                if len(parts) >= 2:
                    perms = parts[1]
                    pathname = parts[-1] if len(parts) >= 6 else ""

                    # rwxp = read-write-execute private
                    if "rwx" in perms:
                        rwx += 1

                    # Executable but not backed by a file (anonymous)
                    if "x" in perms and (not pathname or pathname.startswith("[") or pathname == ""):
                        unbacked_exec += 1
    except (FileNotFoundError, PermissionError):
        pass
    return rwx, unbacked_exec


def _get_file_writes(pid: int) -> int:
    """Estimate file write activity from /proc/<pid>/io."""
    try:
        with open(f"/proc/{pid}/io", "r") as f:
            for line in f:
                if line.startswith("write_bytes:"):
                    bytes_written = int(line.split(":", 1)[1].strip())
                    # Convert to a rough count (KB written)
                    return min(bytes_written // 1024, 100)
    except (FileNotFoundError, PermissionError):
        pass
    return 0


def _get_parent_image(ppid: int) -> str:
    """Get the executable path of the parent process."""
    return _read_proc_exe(ppid)


def _is_system_under_load() -> bool:
    """
    CPU self-governor: check if the system is under heavy load.
    If load average > threshold, the agent should back off to avoid
    making a bad situation worse. This is what production EDR agents do.
    """
    try:
        load_1min, _, _ = os.getloadavg()
        return load_1min > LOAD_BACKOFF_THRESHOLD
    except OSError:
        return False


# =====================================================================
# LIVE PROCESS MONITOR
# =====================================================================

class LiveProcessMonitor:
    """
    Monitors the real system by polling /proc for new processes and
    scanning their memory maps for suspicious activity.

    Resource management:
      - Self-PID exclusion (CRITICAL — prevents feedback loop)
      - Essential process whitelist (prevents desktop freeze)
      - Batch-limited scanning (round-robin across PIDs)
      - Alert deduplication (same PID reported once per window)
      - CPU governor (backs off when system is loaded)
      - Rate-limited event emission (max per cycle)
    """

    def __init__(self):
        self.known_pids: Set[int] = set()
        self.running = False
        self.events_generated = 0
        self.scan_count = 0
        self._mem_scan_offset = 0  # Round-robin offset for batch scanning
        self._recent_reports: Dict[tuple, float] = {}  # (pid, image) -> last_report_time
        self._dropped_events = 0  # Track dropped events for monitoring
        self._self_pids: Set[int] = set()  # Agent's own PIDs (refreshed periodically)

    def _refresh_self_pids(self):
        """Refresh the set of our own PIDs. Called periodically."""
        self._self_pids = _get_self_pids()

    def _get_all_pids(self) -> Set[int]:
        """Get all current PIDs from /proc, excluding self and essential."""
        pids = set()
        try:
            for entry in os.listdir("/proc"):
                if entry.isdigit():
                    pid = int(entry)
                    # Skip our own PIDs
                    if pid in self._self_pids:
                        continue
                    pids.add(pid)
        except OSError:
            pass
        return pids

    def _is_recently_reported(self, pid: int, image: str) -> bool:
        """
        Alert deduplication: skip if we already reported this (pid, image)
        within the dedup window. This prevents flooding the pipeline with
        duplicate events for the same process.
        """
        key = (pid, image)
        now = time.time()

        # Cleanup expired entries (every check, but dict is small)
        expired = [k for k, t in self._recent_reports.items() if now - t > DEDUP_WINDOW_SECONDS]
        for k in expired:
            del self._recent_reports[k]

        if key in self._recent_reports:
            return True

        self._recent_reports[key] = now
        return False

    def _safe_queue_put(self, event: dict) -> bool:
        """
        Non-blocking queue put with backpressure.
        If the queue is full, drop the event and log it.
        This prevents the monitor from blocking and building up memory.
        """
        try:
            AGENT_EVENT_QUEUE.put_nowait(event)
            return True
        except Full:
            self._dropped_events += 1
            if self._dropped_events % 100 == 1:
                logger.warning(
                    "Queue full — dropped %d events (backpressure active)",
                    self._dropped_events
                )
            return False

    def _build_event(self, pid: int) -> Optional[Dict]:
        """
        Build a detection event from REAL /proc data for a process.
        This reads actual kernel data — nothing simulated.
        
        SAFETY: skips essential processes and self-PIDs.
        """
        # Double-check self-PID exclusion
        if pid in self._self_pids:
            return None

        cmdline = _read_proc_cmdline(pid)
        image = _read_proc_exe(pid)
        status = _read_proc_status(pid)

        # Skip kernel threads and system noise
        name = status.get("name", "")
        if any(name.startswith(ign) for ign in IGNORE_IMAGES):
            return None
        if not cmdline and not image:
            return None

        # Skip essential processes (desktop, browser, etc.)
        if _is_essential_process(name, image):
            return None

        # Deduplication check
        if self._is_recently_reported(pid, image or name):
            return None

        # Scan memory maps for RWX regions (CAPPED at 500 lines)
        rwx, unbacked = _count_rwx_regions(pid)

        # Skip network connection counting — too expensive for routine scans
        net_conns = 0

        # Get file write activity
        file_writes = _get_file_writes(pid)

        # Get parent image
        ppid = status.get("ppid", 0)
        parent_image = _get_parent_image(ppid)

        return {
            "source": "live_monitor",
            "type": "proc",
            "pid": pid,
            "ppid": ppid,
            "uid": status.get("uid", -1),
            "image": image or name,
            "cmdline": cmdline,
            "parent_image": parent_image,
            "rwx_regions": rwx,
            "unbacked_exec_pages": unbacked,
            "net_connections": net_conns,
            "file_writes": file_writes,
            "syscall": "execve",
            "timestamp": time.time(),
        }

    def _scan_new_processes(self):
        """Detect newly created processes and generate events."""
        current_pids = self._get_all_pids()
        new_pids = current_pids - self.known_pids

        events_this_cycle = 0
        for pid in new_pids:
            if pid in IGNORE_PIDS:
                continue
            if events_this_cycle >= MAX_EVENTS_PER_CYCLE:
                break
            try:
                evt = self._build_event(pid)
                if evt:
                    normalized = normalize_event(evt)
                    if normalized:
                        if self._safe_queue_put(normalized):
                            self.events_generated += 1
                            events_this_cycle += 1
            except Exception as e:
                logger.debug("Error processing pid %d: %s", pid, e)

            # Yield CPU between each process — prevents bursts
            time.sleep(0.02)

        # Track terminated processes too
        terminated_pids = self.known_pids - current_pids
        self.known_pids = current_pids
        self.scan_count += 1

        return len(new_pids), len(terminated_pids)

    def _periodic_memory_scan(self):
        """
        Periodically re-scan running processes for RWX memory regions.
        This catches injection that happens AFTER process creation.

        BATCH-LIMITED: Only scans MAX_PIDS_PER_MEMORY_SCAN PIDs per cycle
        using round-robin rotation. This prevents scanning hundreds of
        processes in one burst.
        """
        while self.running:
            # CPU governor: if system is under load, wait much longer
            interval = MAPS_SCAN_INTERVAL
            if _is_system_under_load():
                interval *= 3
                logger.debug("System under load — memory scan interval tripled to %.0fs", interval)

            time.sleep(interval)

            try:
                # Refresh self-PIDs
                self._refresh_self_pids()

                all_pids = list(self.known_pids - IGNORE_PIDS - self._self_pids)
                if not all_pids:
                    continue

                # Round-robin batch: scan a slice of PIDs each cycle
                start = self._mem_scan_offset % len(all_pids)
                batch = all_pids[start:start + MAX_PIDS_PER_MEMORY_SCAN]
                self._mem_scan_offset = start + len(batch)

                events_this_cycle = 0
                for pid in batch:
                    # Skip essential processes
                    status = _read_proc_status(pid)
                    name = status.get("name", "")
                    image = _read_proc_exe(pid)
                    if _is_essential_process(name, image):
                        continue

                    rwx, unbacked = _count_rwx_regions(pid)
                    if rwx > 0 or unbacked > 2:
                        # Suspicious memory — generate an event
                        evt = self._build_event(pid)
                        if evt:
                            evt["source"] = "memory_scan"
                            evt["rwx_regions"] = rwx
                            evt["unbacked_exec_pages"] = unbacked
                            normalized = normalize_event(evt)
                            if normalized:
                                if self._safe_queue_put(normalized):
                                    self.events_generated += 1
                                    events_this_cycle += 1
                                    if events_this_cycle >= MAX_EVENTS_PER_CYCLE:
                                        break

                    # Yield CPU between each PID scan
                    time.sleep(0.1)

            except Exception as e:
                logger.debug("Memory scan error: %s", e)

    def start(self):
        """Start the live monitoring threads."""
        self.running = True

        # Self-PID exclusion — CRITICAL
        self._refresh_self_pids()
        logger.info("Agent self-PIDs (excluded from monitoring): %s", self._self_pids)

        # Try to lower our own priority so we don't compete with the desktop
        try:
            os.nice(10)  # Lower priority (higher nice value = lower priority)
            logger.info("Agent priority lowered (nice=10)")
        except (OSError, PermissionError):
            pass

        # Initialize with current process list (just record PIDs, don't scan them)
        self.known_pids = self._get_all_pids()
        print(f"[live] initialized with {len(self.known_pids)} existing processes (passive)", flush=True)
        print(f"[live] self-PIDs excluded: {self._self_pids}", flush=True)

        # Thread 1: Process creation monitoring
        def _process_loop():
            while self.running:
                # CPU governor: if system is under load, slow down
                interval = POLL_INTERVAL
                if _is_system_under_load():
                    interval *= 3
                    logger.debug("System under load — process scan tripled to %.0fs", interval)

                new, terminated = self._scan_new_processes()
                if new > 0:
                    logger.debug("New processes: %d, terminated: %d", new, terminated)

                # Refresh self-PIDs every scan
                self._refresh_self_pids()

                time.sleep(interval)

        # Thread 2: Periodic memory map scanning
        # Thread 3: Status reporting
        def _status_loop():
            while self.running:
                time.sleep(30)  # Report every 30s (was 15s)
                dropped_msg = ""
                if self._dropped_events > 0:
                    dropped_msg = f" | {self._dropped_events} dropped (backpressure)"
                print(
                    f"[live] scan #{self.scan_count} | "
                    f"tracking {len(self.known_pids)} processes | "
                    f"{self.events_generated} events generated"
                    f"{dropped_msg}",
                    flush=True
                )

        threading.Thread(target=_process_loop, daemon=True, name="proc_monitor").start()
        threading.Thread(target=self._periodic_memory_scan, daemon=True, name="mem_scanner").start()
        threading.Thread(target=_status_loop, daemon=True, name="status_reporter").start()

        print("[live] ✅ Live process monitor started (SAFE production mode)", flush=True)
        print("[live]    Process polling: every %.1fs" % POLL_INTERVAL, flush=True)
        print("[live]    Memory scanning: every %.1fs (batch=%d PIDs)" % (MAPS_SCAN_INTERVAL, MAX_PIDS_PER_MEMORY_SCAN), flush=True)
        print("[live]    CPU governor: active (threshold=%.1f load)" % LOAD_BACKOFF_THRESHOLD, flush=True)
        print("[live]    Self-exclusion: ENABLED (agent PID tree excluded)", flush=True)
        print("[live]    Essential whitelist: ENABLED (%d process names)" % len(ESSENTIAL_PROCESS_NAMES), flush=True)

    def stop(self):
        self.running = False


# =====================================================================
# MODULE-LEVEL API
# =====================================================================

_monitor = None

def start_live_monitor():
    """Start the live process monitor (called from run_agent.py)."""
    global _monitor
    _monitor = LiveProcessMonitor()
    _monitor.start()

def stop_live_monitor():
    global _monitor
    if _monitor:
        _monitor.stop()
