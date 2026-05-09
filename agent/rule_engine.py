"""
Enterprise Rule Engine – Phase 3 (Complete)
============================================
Detection rules covering:
  - Windows: LOLBins, PowerShell, WMI, persistence
  - Linux: Fileless in-memory execution correlation
  - Process injection (ptrace, memfd_create, /proc/pid/mem)
  - DLL injection (cross-process loads, suspicious paths)
  - Privilege escalation (setuid, sudo abuse)
  - Entropy-based command analysis
  - LOLBins chain correlation

Integrates ML scoring via decision_engine for score fusion.
Maps all detections to MITRE ATT&CK techniques.
"""

import json
import os
import time
import platform
import logging
from typing import Dict, List, Tuple
from queue import Queue, Empty


from agent import actions

logger = logging.getLogger("rule_engine")

# --------------------------------------------------
# Constants
# --------------------------------------------------

SEVERITY_LEVELS = ["info", "low", "medium", "high", "critical"]

BASE_DIR = os.path.dirname(__file__)
ALERTS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "alerts"))
os.makedirs(ALERTS_DIR, exist_ok=True)

OS_TYPE = platform.system().lower()

# Self-PID guard — NEVER act on our own process tree
_SELF_PID = os.getpid()
_SELF_PPID = os.getppid()

# --------------------------------------------------
# Runtime state (EDR-style correlation memory)
# --------------------------------------------------

# pid → memory execution signals (5s correlation window)
LINUX_MEM_STATE = {}

# pid → recent event chain (for LOLBins chain detection)
PROCESS_CHAIN = {}

# --------------------------------------------------
# RATE LIMITING & RESOURCE MANAGEMENT
# --------------------------------------------------

# Alert file write rate limiter
_alert_timestamps = []     # Timestamps of recent alert file writes
ALERT_RATE_LIMIT = 5       # Max alert files per window (reduced from 10)
ALERT_RATE_WINDOW = 60.0   # Window in seconds (increased from 30)

# State cleanup tracking
_last_state_cleanup = time.time()
STATE_CLEANUP_INTERVAL = 60.0  # Cleanup correlation state every 60s

# ML inference threshold (detection funnel)
ML_SCORE_THRESHOLD = 4  # Only run ML if rule_score >= this

# Processing throttle — prevent CPU saturation
EVENT_PROCESSING_DELAY = 0.1  # 100ms between events

# --------------------------------------------------
# ALERT PERSISTENCE
# --------------------------------------------------

def _save_alert(alert):
    fname = f"incident_{int(time.time())}_{alert['event'].get('pid', 0)}.json"
    path = os.path.join(ALERTS_DIR, fname)
    alert["incident_id"] = fname.replace(".json", "")
    with open(path, "w") as f:
        json.dump(alert, f, indent=2)
    return path


# --------------------------------------------------
# SCORING RULES
# --------------------------------------------------

def score_event(evt: Dict) -> Tuple[int, str, List[str], float]:
    """
    Apply all detection rules and return (score, severity, reasons, probability).
    """
    score = 0
    reasons = []

    cmd = (evt.get("cmdline") or "").lower()
    image = (evt.get("image") or "").lower()
    parent = (evt.get("parent_image") or "").lower()
    syscall = (evt.get("syscall") or "").lower()

    # =========================
    # ENCODED COMMAND DETECTION
    # =========================
    if evt.get("encoded"):
        score += 8
        reasons.append("encoded_powershell")

    # =========================
    # LOLBins ABUSE
    # =========================
    if evt.get("lolbins"):
        score += 7
        reasons.append("lolbins_abuse")

    # =========================
    # NETWORK DOWNLOAD
    # =========================
    if evt.get("net_download"):
        score += 6
        reasons.append("network_loader")

    # =========================
    # WMI EXECUTION
    # =========================
    if evt.get("wmi_exec"):
        score += 9
        reasons.append("wmi_execution")

    # =========================
    # PERSISTENCE
    # =========================
    if evt.get("persistence"):
        score += 10
        reasons.append("persistence_attempt")

    # =========================
    # SCRIPTED DOWNLOAD COMBO
    # =========================
    if evt.get("script_host") and evt.get("net_download"):
        score += 6
        reasons.append("scripted_download")

    # =========================
    # PROCESS INJECTION DETECTION
    # =========================
    if evt.get("injection_signal"):
        score += 11
        reasons.append("process_injection")

        # Check for ptrace-specific abuse
        if "ptrace" in cmd or syscall == "ptrace":
            score += 3
            reasons.append("ptrace_abuse")

        # Check for memfd_create (fileless execution)
        if "memfd_create" in cmd or syscall == "memfd_create":
            score += 4
            reasons.append("memfd_create_exec")

        # Check for /proc/pid/mem writes
        if "/proc/" in cmd and "mem" in cmd:
            score += 5
            reasons.append("proc_mem_write")

    # =========================
    # DLL INJECTION DETECTION
    # =========================
    dll_path = (evt.get("dll_path") or "").lower()
    if dll_path:
        suspicious_dll_dirs = ["/tmp/", "/dev/shm/", "\\users\\public\\", "\\temp\\", "\\appdata\\"]
        if any(d in dll_path for d in suspicious_dll_dirs):
            score += 10
            reasons.append("dll_injection")

    # Cross-process DLL load (target_pid != 0 and has DLL)
    target_pid = int(evt.get("target_pid", 0) or 0)
    if target_pid > 0 and dll_path:
        score += 8
        reasons.append("cross_process_dll_load")

    # =========================
    # PRIVILEGE ESCALATION
    # =========================
    if evt.get("privesc_signal"):
        score += 9
        reasons.append("privilege_escalation")

    # setuid/setgid syscall
    if syscall in ("setuid", "setgid"):
        score += 7
        reasons.append("setuid_abuse")

    # sudo/su abuse with suspicious commands
    if "sudo" in cmd and any(x in cmd for x in ["bash", "sh", "/bin/", "shadow", "passwd"]):
        score += 5
        reasons.append("sudo_abuse")

    # =========================
    # EXEC FROM TEMPORARY DIRS
    # =========================
    if evt.get("exec_from_tmp"):
        score += 6
        reasons.append("exec_from_temp_dir")

    # =========================
    # ENTROPY-BASED DETECTION
    # =========================
    entropy = float(evt.get("cmdline_entropy", 0) or 0)
    if entropy > 4.5 and len(cmd) > 50:
        score += 4
        reasons.append("high_entropy_command")

    # =========================
    # FILELESS MEMORY EXECUTION CORRELATION (Cross-Platform)
    # =========================
    pid = evt.get("pid")
    if pid:
        state = LINUX_MEM_STATE.setdefault(pid, {
            "rwx": False,
            "unbacked": False,
            "timestamp": time.time()
        })

        # RWX memory region
        if int(evt.get("rwx_regions", 0) or 0) > 0:
            state["rwx"] = True

        # Anonymous executable pages
        if int(evt.get("unbacked_exec_pages", 0) or 0) > 0:
            state["unbacked"] = True

        # Correlation window (5 seconds)
        if state["rwx"] and state["unbacked"]:
            if time.time() - state["timestamp"] <= 5.0:
                score += 12
                reasons.append("fileless_memory_execution")
            LINUX_MEM_STATE.pop(pid, None)

        # Expire old state
        now = time.time()
        expired = [p for p, s in LINUX_MEM_STATE.items() if now - s["timestamp"] > 10]
        for p in expired:
            LINUX_MEM_STATE.pop(p, None)

    # =========================
    # LOLBIN CHAIN CORRELATION
    # =========================
    if pid:
        chain = PROCESS_CHAIN.setdefault(pid, [])
        chain.append({
            "image": image,
            "cmd": cmd,
            "time": time.time(),
        })
        # If 3+ LOLBins events from same PID in 30 seconds
        recent = [e for e in chain if time.time() - e["time"] < 30]
        PROCESS_CHAIN[pid] = recent
        lolbin_count = sum(1 for e in recent if any(
            lb in e["cmd"] for lb in [
                "powershell", "wmic", "rundll32", "mshta",
                "certutil", "curl", "wget", "python",
            ]
        ))
        if lolbin_count >= 3:
            score += 8
            reasons.append("lolbin_chain_correlation")

    # =========================
    # LATERAL MOVEMENT INDICATORS
    # =========================
    lateral_patterns = [
        "psexec", "smbclient", "wmiexec", "evil-winrm",
        "nc -e", "ncat -e", "/dev/tcp/", "exfil",
    ]
    if any(p in cmd for p in lateral_patterns):
        score += 7
        reasons.append("lateral_movement")

    # =========================
    # THREAT INTELLIGENCE IoC MATCHING
    # =========================
    try:
        from agent.threat_intel import match_iocs
        ioc_matches = match_iocs(evt)
        for ioc in ioc_matches:
            score += {"critical": 15, "high": 10, "medium": 5}.get(ioc.get("severity"), 3)
            reasons.append(f"ioc_{ioc['type']}")
    except Exception:
        ioc_matches = []

    # =========================
    # FINAL SCORE COMPUTATION
    # =========================
    if score == 0:
        return 0, None, [], 0.0

    # Deduplicate reasons
    reasons = list(dict.fromkeys(reasons))

    sev_idx = min(len(SEVERITY_LEVELS) - 1, score // 6)
    sev = SEVERITY_LEVELS[sev_idx]
    prob = round(min(1.0, score / 25), 2)

    return score, sev, reasons, prob


# --------------------------------------------------
# MAIN EVALUATION LOOP (with ML Integration)
# --------------------------------------------------

def _cleanup_correlation_state():
    """Proactively clean up expired correlation state to prevent memory leaks."""
    global _last_state_cleanup
    now = time.time()
    if now - _last_state_cleanup < STATE_CLEANUP_INTERVAL:
        return
    _last_state_cleanup = now

    # Expire LINUX_MEM_STATE entries older than 60s
    expired_mem = [p for p, s in LINUX_MEM_STATE.items() if now - s.get("timestamp", 0) > 60]
    for p in expired_mem:
        LINUX_MEM_STATE.pop(p, None)

    # Expire PROCESS_CHAIN entries older than 60s
    expired_chain = []
    for pid, chain in PROCESS_CHAIN.items():
        recent = [e for e in chain if now - e.get("time", 0) < 60]
        if not recent:
            expired_chain.append(pid)
        else:
            PROCESS_CHAIN[pid] = recent
    for pid in expired_chain:
        PROCESS_CHAIN.pop(pid, None)

    if expired_mem or expired_chain:
        logger.debug("State cleanup: expired %d mem_state, %d chain entries",
                     len(expired_mem), len(expired_chain))


def _is_alert_rate_ok() -> bool:
    """Check if we're within the alert file write rate limit."""
    now = time.time()
    # Remove timestamps outside the window
    while _alert_timestamps and now - _alert_timestamps[0] > ALERT_RATE_WINDOW:
        _alert_timestamps.pop(0)
    return len(_alert_timestamps) < ALERT_RATE_LIMIT


def _is_self_pid(pid) -> bool:
    """Check if a PID belongs to our own process tree."""
    try:
        pid_int = int(pid)
        return pid_int == _SELF_PID or pid_int == _SELF_PPID
    except (TypeError, ValueError):
        return False


def evaluate_events(q: Queue, policy_path: str):
    """
    Main detection loop (production-hardened, SAFE mode):
    1. Dequeue events (with timeout for idle cleanup)
    2. Skip self-PID events (prevent feedback loop)
    3. Apply rule scoring
    4. Apply ML inference ONLY for suspicious events (score >= threshold)
    5. Fuse scores
    6. Enrich with MITRE ATT&CK mapping
    7. Save alert (rate-limited)
    
    NOTE: Auto-mitigation (kill/freeze) is DISABLED.
    Forensics and mitigation are available via the dashboard only.
    This prevents the agent from freezing the desktop or killing
    essential system processes.
    """
    print("[rule] engine active (ML-integrated, SAFE production mode)", flush=True)
    print("[rule] ⚠️  Auto-mitigation DISABLED — use dashboard for manual actions", flush=True)
    print(f"[rule] Self-PID guard: PID={_SELF_PID}, PPID={_SELF_PPID}", flush=True)

    # Import decision engine (with fault tolerance)
    try:
        from agent.decision_engine import ml_infer, fuse_scores, enrich_alert, get_mitre_techniques
        ml_available = True
        print("[rule] ML decision engine loaded ✅", flush=True)
    except Exception as e:
        ml_available = False
        print(f"[rule] ML decision engine unavailable: {e} — rules-only mode", flush=True)

    while True:
        # Use timeout so we can do periodic cleanup even when idle
        try:
            evt = q.get(timeout=2.0)
        except Empty:
            # Timeout — do periodic cleanup
            _cleanup_correlation_state()
            continue
        except Exception:
            _cleanup_correlation_state()
            continue

        if not isinstance(evt, dict):
            continue

        # SELF-PID GUARD: never process events about ourselves
        evt_pid = evt.get("pid")
        if evt_pid and _is_self_pid(evt_pid):
            continue

        # Processing throttle — prevent CPU saturation
        time.sleep(EVENT_PROCESSING_DELAY)

        # Periodic state cleanup
        _cleanup_correlation_state()

        # --- Step 1: Rule scoring ---
        rule_score, severity, reasons, prob = score_event(evt)

        # --- Step 2: ML inference (ONLY for suspicious events) ---
        # Detection funnel: cheap rule scoring first, expensive ML only when needed
        ml_result = {"ml_available": False, "ml_score": 0, "ml_probability": 0.0}
        if ml_available and rule_score >= ML_SCORE_THRESHOLD:
            try:
                ml_result = ml_infer(evt)
            except Exception as e:
                logger.warning("ML inference failed: %s", e)

        # --- Step 3: Score fusion ---
        if ml_available and ml_result.get("ml_available"):
            fusion = fuse_scores(rule_score, ml_result)
            final_score = fusion["final_score"]
            severity = fusion["verdict"]

            # If ML detected but rules didn't, still alert
            if rule_score == 0 and ml_result.get("ml_malicious"):
                final_score = max(final_score, 8)
                severity = "medium"
                reasons.append("ml_behavioral_anomaly")
        else:
            final_score = rule_score

        if final_score == 0 and rule_score == 0:
            continue

        # Recalculate probability
        prob = round(min(1.0, final_score / 25), 2)

        # --- Step 4: Build alert ---
        alert = {
            "timestamp": int(time.time()),
            "severity": severity,
            "score": final_score,
            "rule_score": rule_score,
            "prob": prob,
            "reasons": reasons,
            "event": evt,
            "ml_result": ml_result,
            "actions": {"executed": [], "recommended": []},
        }

        # --- Step 5: MITRE ATT&CK enrichment ---
        if ml_available:
            try:
                alert = enrich_alert(alert)
            except Exception:
                pass

        # --- Step 5b: Threat Intelligence IoC enrichment ---
        try:
            from agent.threat_intel import match_iocs, add_ioc_from_alert
            ioc_hits = match_iocs(evt)
            if ioc_hits:
                alert["ioc_matches"] = ioc_hits
            # Learn from confirmed critical alerts
            if severity in ("critical", "high"):
                add_ioc_from_alert(alert)
        except Exception:
            pass

        # --- Step 6: RECOMMEND actions (DO NOT auto-execute) ---
        # All mitigations are manual via the dashboard now.
        # We just record what WOULD be recommended.
        if severity == "critical":
            alert["actions"]["recommended"].append("kernel_contain")
            alert["actions"]["recommended"].append("forensics")
        elif severity == "high":
            alert["actions"]["recommended"].append("forensics")
            alert["actions"]["recommended"].append("investigate")
        elif severity == "medium":
            alert["actions"]["recommended"].append("investigate")

        # --- Step 7: Save alert (rate-limited) ---
        if _is_alert_rate_ok():
            path = _save_alert(alert)
            _alert_timestamps.append(time.time())

            ml_tag = ""
            if ml_result.get("ml_available"):
                ml_tag = f" ML={ml_result['ml_probability']:.2%}"

            print(
                f"ALERT[{severity}] score={final_score} rule={rule_score}{ml_tag} "
                f"reasons={reasons} -> {path}",
                flush=True,
            )
        else:
            # Rate limited — log to console only, no file write
            print(
                f"ALERT[{severity}] score={final_score} rule={rule_score} "
                f"reasons={reasons} [rate-limited, not saved]",
                flush=True,
            )
