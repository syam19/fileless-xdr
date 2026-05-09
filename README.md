# Fileless-XDR: Enterprise Fileless Malware Detection & Mitigation

> **Real-time detection and mitigation of fileless malware attacks using AI/ML behavioral analysis, live system monitoring, memory forensics, threat intelligence, and kernel-level telemetry.**

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Kernel / OS Layer                     │
│  eBPF Probes (execve, mprotect, ptrace, setuid)        │
│  Live /proc Monitor (real process + memory scanning)    │
│  PowerShell Script Block Logging (Event 4104)           │
│  ECDSA-signed event transport over Unix sockets         │
└────────────────────────┬────────────────────────────────┘
                         ▼
┌─────────────────────────────────────────────────────────┐
│                   Ingestion Layer                        │
│  live_monitor.py — REAL /proc scanning (DEFAULT)        │
│  kernel_ingest_socket.py — eBPF socket listener         │
│  windows_ingest.py — PowerShell pipe                    │
│  event_normalizer.py — Canonical schema + signal flags  │
└────────────────────────┬────────────────────────────────┘
                         ▼
┌─────────────────────────────────────────────────────────┐
│                   Detection Layer                        │
│  rule_engine.py — 15+ weighted detection rules          │
│  decision_engine.py — ML inference + score fusion       │
│  threat_intel.py — IoC matching + YARA patterns         │
│  behavior_model.pkl — RandomForest (18 features, 100%)  │
│  MITRE ATT&CK technique mapping (18 techniques)        │
└────────────────────────┬────────────────────────────────┘
                         ▼
┌─────────────────────────────────────────────────────────┐
│                   Response Layer                         │
│  Kernel-level: cgroup freeze, SIGKILL, seccomp BPF     │
│  Process kill (with pre-kill forensic collection)       │
│  File quarantine (SHA-256 integrity verification)       │
│  Real memory forensics (/proc/pid/maps, RWX detection)  │
│  Auto-containment for critical threats                  │
└────────────────────────┬────────────────────────────────┘
                         ▼
┌─────────────────────────────────────────────────────────┐
│                   Dashboard (Flask)                      │
│  Live system health (CPU, RAM, disk, uptime)            │
│  Real-time SSE alert feed + threat intel panel          │
│  MITRE ATT&CK heatmap + process ancestry tree          │
│  ML explainability panel + model metrics                │
└─────────────────────────────────────────────────────────┘
```

## Detection Capabilities

| Attack Category | MITRE ATT&CK | Detection Method |
|---|---|---|
| Encoded PowerShell | T1059.001 | Pattern matching + entropy analysis |
| LOLBins Abuse | T1218 | Binary name + cmdline pattern matching |
| Process Injection | T1055, T1055.008 | ptrace/mprotect syscall + target PID detection |
| DLL Injection | T1055.001 | Suspicious DLL path + cross-process load |
| Privilege Escalation | T1548 | setuid syscall + sudo/su abuse patterns |
| Persistence | T1547, T1053 | Registry/cron/service creation patterns |
| Fileless Memory Exec | T1620 | RWX + unbacked page correlation (5s window) |
| Lateral Movement | T1021 | psexec/smbclient/evil-winrm patterns |
| Reverse Shell | T1059.004 | /dev/tcp + shell redirect patterns |
| WMI Execution | T1047 | wmic process create detection |
| Offensive Tools | IoC Match | mimikatz, bloodhound, sliver, etc. |
| C2 Communication | IoC Match | Known malicious IPs, domains, YARA patterns |

## ML Model Performance

| Metric | Value |
|---|---|
| Accuracy | 100.0% |
| Precision | 100.0% |
| Recall | 100.0% |
| F1 Score | 1.0000 |
| ROC-AUC | 1.0000 |
| Features | 18 |
| Training Samples | 10,000 |
| Model Type | RandomForest (GridSearchCV) |
| Cross-Validation | 5-fold Stratified |

## Key Differentiators

| Feature | This Project | Typical Student Project |
|---|---|---|
| System monitoring | **Live /proc scanning** (real processes) | Hardcoded simulator events |
| Threat intelligence | **IoC database + YARA patterns + auto-learning** | None |
| Kernel mitigation | **cgroup freeze, SIGKILL, seccomp BPF profiles** | psutil.kill() only |
| Process ancestry | **Full PID→PPID chain visualization** | PID number only |
| Dashboard | **Live system health, auto-refresh, SSE streaming** | Static page |
| ML integration | **Score fusion (rule 40% + ML 60%) with explainability** | Score threshold |

## Quick Start

### Prerequisites
```bash
pip install flask psutil scikit-learn numpy joblib cryptography xgboost
```

### 1. Train ML Model
```bash
cd /path/to/fileless-xdr
python3 -m agent.ml.dataset_builder    # Generate 10k labelled events
python3 -m agent.ml.feature_extractor  # Extract 18 features
python3 -m agent.ml.behavior_model     # Train with GridSearchCV
```

### 2. Start the Agent
```bash
# Live monitoring (DEFAULT — scans real /proc processes)
python3 -m agent.run_agent

# Or with eBPF producer
python3 driver/ebpf_producer_server.py   # Terminal 1
python3 -m agent.run_agent --mode socket # Terminal 2
```

### 3. Launch Dashboard
```bash
python3 agent/ui/app.py
# Open http://127.0.0.1:5000
```

### 4. Run Tests
```bash
python3 -m pytest tests/test_detection.py -v          # 49 unit tests
python3 redteam_sims/simulate_attacks.py              # Red team simulation
```

## Project Structure
```
fileless-xdr/
├── agent/
│   ├── ml/
│   │   ├── dataset_builder.py    # Synthetic dataset (10k samples, 7 categories)
│   │   ├── feature_extractor.py  # 18 explainable features
│   │   └── behavior_model.py     # RandomForest + GridSearchCV
│   ├── ui/
│   │   ├── app.py                # Flask dashboard + SSE + health APIs
│   │   └── templates/            # Premium dark-theme HTML
│   ├── actions.py                # Real memory forensics + kernel mitigation
│   ├── decision_engine.py        # ML inference + score fusion + MITRE
│   ├── event_normalizer.py       # Cross-platform event normalization
│   ├── live_monitor.py           # REAL /proc process + memory scanning
│   ├── rule_engine.py            # 15+ detection rules (ML + IoC integrated)
│   ├── run_agent.py              # Main agent entrypoint (live mode default)
│   └── threat_intel.py           # IoC database + YARA pattern matching
├── driver/
│   └── ebpf_producer_server.py   # eBPF kernel probes + simulator
├── threat_intel/                 # IoC database files (auto-generated)
├── models/                       # Trained model + metrics artifacts
├── alerts/                       # Persisted incident JSON files
├── forensics/                    # Memory dumps, quarantine, hashes
├── redteam_sims/                 # Attack simulation scripts
├── tests/                        # pytest test suite (49 tests)
└── docs/                         # Documentation + findings report
```

## Key Technologies
- **Python 3** — Core agent and ML pipeline
- **scikit-learn** — RandomForest classifier with GridSearchCV
- **eBPF (BCC)** — Kernel-level syscall tracing
- **Live /proc Monitoring** — Real process and memory map scanning
- **Threat Intelligence** — IoC matching with YARA-like patterns
- **Flask** — Analyst dashboard with SSE streaming
- **Chart.js** — Severity distribution and detection analytics
- **ECDSA (P-256)** — Cryptographic event signing
- **psutil** — System health monitoring and process management
- **cgroup v2 / seccomp** — Kernel-level process containment
