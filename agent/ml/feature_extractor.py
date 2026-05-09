"""
agent/ml/feature_extractor.py

Enterprise-grade feature extraction for Fileless-XDR.
Extracts 18 explainable numerical features from raw events
covering all attack categories:
  - Memory anomalies (RWX, unbacked pages)
  - Command analysis (encoding, entropy, LOLBins)
  - Process lineage (parent anomaly, exec-from-tmp)
  - Injection indicators (target PID, suspicious syscalls)
  - Privilege signals (UID=0, setuid syscalls)
  - Persistence indicators
  - Network/file activity anomalies
"""

import json
import math
import re
import numpy as np
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = ROOT / "dataset"
DATASET_FILE = DATASET_DIR / "fileless_dataset.jsonl"

FEATURES_FILE = DATASET_DIR / "X.npy"
LABELS_FILE = DATASET_DIR / "y.npy"
FEATURE_MAP_FILE = DATASET_DIR / "feature_map.json"

DATASET_DIR.mkdir(exist_ok=True)

# =====================================================================
# EXPLAINABLE FEATURE MAP (18 features)
# =====================================================================

FEATURE_MAP = {
    "rwx_regions": 0,
    "unbacked_exec_pages": 1,
    "has_encoded_command": 2,
    "lolbin_usage": 3,
    "exec_from_tmp": 4,
    "high_risk_shell": 5,
    "cmdline_entropy": 6,
    "cmdline_length": 7,
    "parent_child_anomaly": 8,
    "injection_indicator": 9,
    "has_target_pid": 10,
    "suspicious_syscall": 11,
    "is_root_uid": 12,
    "privilege_escalation_signal": 13,
    "persistence_indicator": 14,
    "net_connections": 15,
    "file_writes": 16,
    "suspicious_dll_path": 17,
}

NUM_FEATURES = len(FEATURE_MAP)

# =====================================================================
# DETECTION PATTERNS
# =====================================================================

LOLBIN_PATTERNS = [
    "powershell", "pwsh", "cmd.exe", "rundll32", "mshta",
    "certutil", "bitsadmin", "regsvr32", "wmic", "msiexec",
    "cmstp", "curl", "wget", "python -c", "python3 -c",
    "perl -e", "ruby -e", "php -r",
]

SHELL_RISK_PATTERNS = [
    "| sh", "| bash", "eval(", "exec(", "exec 3<>",
    "import os; os.system", "/dev/tcp/", "fsockopen",
    "reverse_shell", "bind_shell", ">& /dev/tcp",
]

PRIVESC_PATTERNS = [
    "sudo ", "su -", "pkexec", "setuid", "chmod u+s",
    "chmod 4755", "chown root", "doas ", "CVE-",
    "nmap --interactive",
]

PERSISTENCE_PATTERNS = [
    "CurrentVersion\\Run", "schtasks", "crontab",
    "rc.local", "systemctl enable", "init.d",
    ".bashrc", ".profile", "wmic startup",
    "RunOnce", "/etc/cron",
]

INJECTION_SYSCALLS = ["ptrace", "mprotect", "process_vm_writev", "memfd_create"]

SUSPICIOUS_DLL_DIRS = ["/tmp/", "/dev/shm/", "C:\\Users\\Public\\", "C:\\Temp\\", "\\AppData\\"]

SUSPICIOUS_PARENTS = [
    "/tmp/", "/dev/shm/", ".hidden", "cmd.exe",
    "powershell.exe", "pwsh",
]

# =====================================================================
# FEATURE EXTRACTION
# =====================================================================

def _entropy(s: str) -> float:
    """Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def extract_features(evt: dict) -> np.ndarray:
    """
    Extract a fixed-length numerical feature vector from a single event dict.
    Handles both raw events and nested event schemas.
    """
    cmd = (evt.get("cmdline") or "").lower()
    image = (evt.get("image") or "").lower()
    parent = (evt.get("parent_image") or "").lower()
    dll_path = (evt.get("dll_path") or "").lower()
    syscall = (evt.get("syscall") or "").lower()

    f = np.zeros(NUM_FEATURES, dtype=np.float32)

    # --- Memory anomalies ---
    f[0] = min(float(evt.get("rwx_regions", 0) or 0), 10.0)
    f[1] = min(float(evt.get("unbacked_exec_pages", 0) or 0), 10.0)

    # --- Command analysis ---
    f[2] = float(any(p in cmd for p in ["-enc", "encodedcommand", "-e iex", "-e new-object"]))
    f[3] = float(any(p in cmd for p in LOLBIN_PATTERNS))
    f[4] = float(image.startswith("/tmp") or image.startswith("/dev/shm") or
                  "/proc/self/fd" in image or "C:\\Temp\\" in image.upper())
    f[5] = float(any(p in cmd for p in SHELL_RISK_PATTERNS))

    # --- Entropy & length ---
    f[6] = round(_entropy(cmd), 4)
    f[7] = min(float(len(cmd)), 500.0)  # capped at 500

    # --- Process lineage ---
    f[8] = float(any(p in parent for p in SUSPICIOUS_PARENTS))

    # --- Injection indicators ---
    f[9] = float(any(p in cmd for p in [
        "inject", "WriteProcessMemory", "dlopen", "/proc/",
        "ptrace", "process_vm_writev", "VirtualAllocEx",
        "CreateRemoteThread", "shellcode", "memfd_create",
    ]))
    f[10] = float(int(evt.get("target_pid", 0) or 0) > 0)
    f[11] = float(syscall in INJECTION_SYSCALLS)

    # --- Privilege escalation ---
    f[12] = float(int(evt.get("uid", 1000) or 1000) == 0)
    f[13] = float(any(p in cmd for p in PRIVESC_PATTERNS))

    # --- Persistence ---
    f[14] = float(any(p.lower() in cmd for p in PERSISTENCE_PATTERNS))

    # --- Network / file activity ---
    f[15] = min(float(evt.get("net_connections", 0) or 0), 50.0)
    f[16] = min(float(evt.get("file_writes", 0) or 0), 50.0)

    # --- DLL path anomaly ---
    f[17] = float(any(d.lower() in dll_path for d in SUSPICIOUS_DLL_DIRS) and len(dll_path) > 0)

    return f


# =====================================================================
# MAIN: Extract features from dataset file
# =====================================================================

def main():
    if not DATASET_FILE.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET_FILE}")

    X, y = [], []

    with open(DATASET_FILE, "r", encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)

            # Support both schemas: {"event": {...}, "label": N} and flat
            if "event" in row:
                evt = row["event"]
                label = row["label"]
            else:
                evt = row
                label = row.get("label")

            if label is None:
                continue

            X.append(extract_features(evt))
            y.append(int(label))

    X = np.asarray(X, dtype=np.float32)
    y = np.asarray(y, dtype=np.int32)

    np.save(FEATURES_FILE, X)
    np.save(LABELS_FILE, y)

    with open(FEATURE_MAP_FILE, "w", encoding="utf-8") as f:
        json.dump(FEATURE_MAP, f, indent=2)

    print("[feature_extractor] ✅ OK")
    print(f"  samples={len(X)} features={X.shape[1]}")
    print(f"  saved: {FEATURES_FILE}, {LABELS_FILE}")
    print(f"  feature map: {list(FEATURE_MAP.keys())}")


if __name__ == "__main__":
    main()
