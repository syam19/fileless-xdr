
## 🎯 Objective
To build the foundational **user-mode agent framework** capable of simulating kernel-level telemetry, performing behavioral rule-based detection of fileless malware indicators, generating forensic data, persisting alerts, and preparing the structure for future ML and kernel integration.

---

## 🏗️ Components Implemented

| Component | Description |
|------------|-------------|
| **agent/kernel_ingest.py** | Simulates kernel telemetry by reading newline-delimited JSON events from `tests/sample_events.json` and normalizing them into a unified event schema. |
| **agent/rule_engine.py** | Core rule evaluator. Scores events, assigns severity, triggers fake forensic actions, sends mock notifications, and writes each alert as a JSON incident under `alerts/`. |
| **agent/config.py** | Watches and automatically reloads the policy file (`default_policy.json`) whenever it changes. Enables live tuning without restarting the agent. |
| **agent/actions.py** | Simulated mitigation and forensics layer. Generates fake memory dumps, logs every action in `logs/agent.log`, and sends console notifications. |
| **agent/run_agent.py** | Main orchestrator. Starts the simulated kernel listener and feeds normalized events into the rule engine for evaluation. |
| **agent/dashboard.py** | Simple CLI dashboard for analysts to list and inspect recent alerts from the `alerts/` folder. |
| **agent/policies/default_policy.json** | Stores thresholds, weights, and scoring rules used by the rule engine. Easily editable for live tuning. |
| **tests/sample_events.json** | Example event stream simulating benign and malicious process activity. |
| **alerts/** | Persistent incident storage directory where each alert is stored as `incident_<timestamp>_<pid>.json` along with fake memory dumps. |
| **logs/agent.log** | Continuous audit log containing mitigation actions, notifications, and forensic file creation records. |

---

## ⚙️ Workflow Overview

1. **Event Simulation & Ingestion**
   - `kernel_ingest.py` reads from `tests/sample_events.json`.
   - Each JSON line represents a kernel-like event (process creation, image load, RWX region count, etc.).
   - Events are normalized and pushed into a shared in-memory queue.

2. **Policy & Rule Evaluation**
   - `rule_engine.py` consumes events from the queue.
   - It loads the latest thresholds and weights from `default_policy.json` (via `ConfigWatcher`).
   - Weighted rules assign scores based on indicators such as:
     - Excessive RWX memory regions  
     - Presence of unbacked executable pages  
     - PowerShell encoded commands  
   - The total score maps to a severity level (`info → critical`) and an approximate detection probability.

3. **Forensics & Mitigation Simulation**
   - A fake 256-byte memory dump file is created in `alerts/` to simulate forensic evidence capture.  
   - Every mitigation and notification is logged to `logs/agent.log`.

4. **Alert Persistence**
   - Each detection produces a structured JSON file:
     ```json
     {
       "incident_id": "incident_1730979004_202_1234",
       "timestamp": 1730979004,
       "event": { ... },
       "score": 14,
       "severity": "high",
       "reasons": ["rwx_regions=3", "unbacked_exec"],
       "prob": 0.95,
       "forensics": { "memory_dump": "alerts/memdump_202_1730979004.bin" },
       "actions": {
         "suggested": ["forensics", "notify"],
         "executed": ["forensics_done"]
       }
     }
     ```

5. **Dashboard Review**
   - Analysts can quickly list alerts with:
     ```bash
     python3 agent/dashboard.py
     ```
   - Output example:
     ```
     === Recent Alerts ===
     incident_1730979004_202_1873 | low      | C:\Windows\System32\powershell.exe
     incident_1730979005_303_2475 | medium   | C:\Windows\Temp\evil.dll
     ```

---

## ✅ Features Delivered in Phase 1

- Modular architecture with ingestion, rules, config, actions, and dashboard.  
- **Live policy reload** — automatic updates when thresholds change.  
- **Persistent incident storage** — every alert saved for audit.  
- **Fake forensic dump generation** (foundation for memory capture).  
- **Unified logging system** (`logs/agent.log`).  
- **CLI dashboard** for reviewing alerts.  
- **Probability scoring** for early model-readiness.  
- **Simulated notifications and mitigations.**  
- Clean separation between configuration and code.  
- Extensible design ready for ML, kernel, and UI integration.

---

## ▶️ How to Run and Verify

```bash
cd ~/fileless-xdr
source .venv/bin/activate
python3 agent/run_agent.py