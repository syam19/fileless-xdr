"""
agent/ui/app.py

Fileless-XDR Premium Action Center
- Modern dark-theme dashboard with real-time alerts
- MITRE ATT&CK heatmap visualization
- Severity distribution analytics
- Real-time alert streaming via SSE
- Comprehensive incident drill-down with explainability
- System health & model performance metrics
"""

import sys
import os
import json
import time
import logging
from pathlib import Path
from datetime import datetime
from flask import Flask, render_template, request, jsonify, Response

# -------------------------------------------------------------------
# PATH SETUP
# -------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.actions import execute_action

ALERTS_DIR = PROJECT_ROOT / "alerts"
MODELS_DIR = PROJECT_ROOT / "models"
TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

# -------------------------------------------------------------------
# DEMO MODE (for cloud deployment)
# -------------------------------------------------------------------
DEMO_MODE = os.environ.get("DEMO_MODE", "").strip() in ("1", "true", "yes")

if DEMO_MODE:
    from agent.ui.demo_data import (
        generate_demo_alerts,
        get_demo_system_health,
        get_demo_live_status,
        get_demo_process_ancestry,
        get_demo_threat_intel_stats,
    )
    generate_demo_alerts()
    logging.info("DEMO MODE enabled — using sample alert data")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

app = Flask(
    __name__,
    template_folder=str(TEMPLATES_DIR),
    static_folder=str(STATIC_DIR),
)

# -------------------------------------------------------------------
# Helpers
# -------------------------------------------------------------------

def list_alerts(limit=50):
    """List alerts, capped at 50 to prevent I/O storms."""
    items = []
    if not ALERTS_DIR.exists():
        return items

    limit = min(limit, 50)  # Hard cap

    for f in sorted(ALERTS_DIR.glob("incident_*.json"), key=os.path.getmtime, reverse=True)[:limit]:
        try:
            with open(f, "r", encoding="utf-8") as fh:
                data = json.load(fh)

            items.append({
                "id": f.stem,
                "image": data.get("event", {}).get("image", "unknown"),
                "severity": data.get("severity", "unknown"),
                "reasons": data.get("reasons", []),
                "score": data.get("score", 0),
                "rule_score": data.get("rule_score", 0),
                "prob": data.get("prob", 0),
                "timestamp": data.get("timestamp", 0),
                "ml_result": data.get("ml_result", {}),
                "mitre_techniques": data.get("mitre_techniques", []),
                "mitre_tactics": data.get("mitre_tactics", []),
                "pid": data.get("event", {}).get("pid"),
                "cmdline": (data.get("event", {}).get("cmdline") or "")[:100],
            })
        except Exception:
            logging.exception("Failed to read alert %s", f)

    return items


# --- Stats cache (30s TTL) ---
_stats_cache = None
_stats_cache_time = 0
STATS_CACHE_TTL = 30  # seconds


def get_stats():
    """Compute dashboard statistics (cached for 30s)."""
    global _stats_cache, _stats_cache_time
    now = time.time()
    if _stats_cache is not None and now - _stats_cache_time < STATS_CACHE_TTL:
        return _stats_cache

    alerts = list_alerts(limit=50)  # Reduced from 500

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    tactic_counts = {}
    technique_counts = {}
    reason_counts = {}
    timeline = {}
    total_ml = 0
    ml_detected = 0

    for a in alerts:
        sev = a.get("severity", "unknown")
        if sev in severity_counts:
            severity_counts[sev] += 1

        # Tactic/technique counts
        for tactic in a.get("mitre_tactics", []):
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
        for tech in a.get("mitre_techniques", []):
            technique_counts[tech] = technique_counts.get(tech, 0) + 1

        # Reason counts
        for r in a.get("reasons", []):
            reason_counts[r] = reason_counts.get(r, 0) + 1

        # Timeline (by hour)
        ts = a.get("timestamp", 0)
        if ts:
            hour = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:00")
            timeline[hour] = timeline.get(hour, 0) + 1

        # ML stats
        ml = a.get("ml_result", {})
        if ml.get("ml_available"):
            total_ml += 1
            if ml.get("ml_malicious"):
                ml_detected += 1

    # Load model metrics
    model_metrics = {}
    metrics_path = MODELS_DIR / "metrics.json"
    if metrics_path.exists():
        try:
            with open(metrics_path, "r") as f:
                model_metrics = json.load(f)
        except Exception:
            pass

    _stats_cache = {
        "total_alerts": len(alerts),
        "severity_counts": severity_counts,
        "tactic_counts": tactic_counts,
        "technique_counts": technique_counts,
        "reason_counts": dict(sorted(reason_counts.items(), key=lambda x: x[1], reverse=True)[:15]),
        "timeline": dict(sorted(timeline.items())),
        "ml_stats": {
            "total_inferences": total_ml,
            "detections": ml_detected,
        },
        "model_metrics": model_metrics,
    }
    _stats_cache_time = now
    return _stats_cache


# -------------------------------------------------------------------
# Routes
# -------------------------------------------------------------------

@app.route("/")
def index():
    alerts = list_alerts(limit=100)
    stats = get_stats()
    return render_template("index.html", alerts=alerts, stats=stats)


@app.route("/incident/<incident_id>")
def incident(incident_id):
    path = ALERTS_DIR / f"{incident_id}.json"

    if not path.exists():
        return "Incident not found", 404

    try:
        with open(path, "r", encoding="utf-8") as fh:
            alert = json.load(fh)
    except Exception:
        return "Failed to load incident", 500

    alert["incident_id"] = incident_id
    alert.setdefault("actions", {})
    alert["actions"].setdefault("executed", [])
    alert.setdefault("ml_result", {})
    alert.setdefault("mitre_attack", [])
    alert.setdefault("mitre_tactics", [])
    alert.setdefault("mitre_techniques", [])
    alert.setdefault("reasons", [])

    return render_template("incident.html", alert=alert)


@app.route("/api/stats")
def api_stats():
    return jsonify(get_stats())


@app.route("/api/alerts")
def api_alerts():
    limit = request.args.get("limit", 50, type=int)
    return jsonify(list_alerts(limit=limit))


@app.route("/api/action", methods=["POST"])
def api_action():
    data = request.json or {}
    incident = data.get("incident")
    action = data.get("action")
    params = data.get("params", {})

    if not incident or not action:
        return jsonify({"ok": False, "error": "missing fields"}), 400

    path = ALERTS_DIR / f"{incident}.json"
    if not path.exists():
        return jsonify({"ok": False, "error": "incident not found"}), 404

    try:
        result = execute_action(action, str(path), params)
        return jsonify(result)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/stream")
def stream():
    """Server-Sent Events endpoint for real-time alert streaming."""
    def generate():
        last_count = len(list(ALERTS_DIR.glob("incident_*.json"))) if ALERTS_DIR.exists() else 0
        while True:
            time.sleep(10)  # Check every 10s (reduced from 2s)
            try:
                current = list(sorted(ALERTS_DIR.glob("incident_*.json"), key=os.path.getmtime, reverse=True))
                if len(current) > last_count:
                    new_alerts = current[:len(current) - last_count]
                    for f in new_alerts[:5]:
                        try:
                            with open(f, "r") as fh:
                                data = json.load(fh)
                            alert_data = {
                                "id": f.stem,
                                "severity": data.get("severity"),
                                "reasons": data.get("reasons", []),
                                "score": data.get("score", 0),
                                "image": data.get("event", {}).get("image"),
                                "timestamp": data.get("timestamp"),
                            }
                            yield f"data: {json.dumps(alert_data)}\n\n"
                        except Exception:
                            pass
                    last_count = len(current)
            except Exception:
                pass

    return Response(generate(), mimetype="text/event-stream")


@app.route("/api/model-metrics")
def api_model_metrics():
    """Return trained model metrics."""
    metrics_path = MODELS_DIR / "metrics.json"
    if not metrics_path.exists():
        return jsonify({"error": "no metrics available"}), 404
    with open(metrics_path, "r") as f:
        return jsonify(json.load(f))


@app.route("/api/feature-importance")
def api_feature_importance():
    """Return feature importance data."""
    imp_path = MODELS_DIR / "feature_importance.json"
    if not imp_path.exists():
        return jsonify({"error": "no importance data"}), 404
    with open(imp_path, "r") as f:
        return jsonify(json.load(f))


@app.route("/api/roc-data")
def api_roc_data():
    """Return ROC curve data."""
    roc_path = MODELS_DIR / "roc_data.json"
    if not roc_path.exists():
        return jsonify({"error": "no ROC data"}), 404
    with open(roc_path, "r") as f:
        return jsonify(json.load(f))


# -------------------------------------------------------------------
# System Health & Live Monitor APIs
# -------------------------------------------------------------------

@app.route("/api/system-health")
def api_system_health():
    """Real-time system health metrics from the monitored host."""
    if DEMO_MODE:
        return jsonify(get_demo_system_health())

    import platform as plat
    health = {
        "hostname": plat.node(),
        "os": f"{plat.system()} {plat.release()}",
        "arch": plat.machine(),
        "cpu_count": os.cpu_count() or 1,
    }

    try:
        import psutil
        health["cpu_percent"] = psutil.cpu_percent(interval=0)  # Non-blocking (was 0.1s blocking)
        mem = psutil.virtual_memory()
        health["memory_total_gb"] = round(mem.total / (1024**3), 1)
        health["memory_used_gb"] = round(mem.used / (1024**3), 1)
        health["memory_percent"] = mem.percent
        health["process_count"] = len(psutil.pids())
        boot = psutil.boot_time()
        uptime_secs = int(time.time() - boot)
        hours, remainder = divmod(uptime_secs, 3600)
        mins, _ = divmod(remainder, 60)
        health["uptime"] = f"{hours}h {mins}m"
        health["uptime_seconds"] = uptime_secs
        # Disk usage
        disk = psutil.disk_usage("/")
        health["disk_total_gb"] = round(disk.total / (1024**3), 1)
        health["disk_used_percent"] = disk.percent
        # Network I/O
        net = psutil.net_io_counters()
        health["net_bytes_sent"] = net.bytes_sent
        health["net_bytes_recv"] = net.bytes_recv
    except ImportError:
        health["error"] = "psutil not available"
    except Exception as e:
        health["error"] = str(e)

    return jsonify(health)


@app.route("/api/live-status")
def api_live_status():
    """Status of the live process monitor (if running)."""
    if DEMO_MODE:
        return jsonify(get_demo_live_status())

    status = {"active": False, "events_generated": 0, "scan_count": 0, "tracked_processes": 0}
    try:
        from agent.live_monitor import _monitor
        if _monitor and _monitor.running:
            status["active"] = True
            status["events_generated"] = _monitor.events_generated
            status["scan_count"] = _monitor.scan_count
            status["tracked_processes"] = len(_monitor.known_pids)
    except Exception:
        pass
    return jsonify(status)


@app.route("/api/threat-intel-stats")
def api_threat_intel_stats():
    """Threat intelligence IoC database statistics."""
    if DEMO_MODE:
        return jsonify(get_demo_threat_intel_stats())

    stats = {"total_iocs": 0, "categories": {}}
    try:
        from agent.threat_intel import load_iocs
        iocs = load_iocs()
        for key, val in iocs.items():
            if isinstance(val, list):
                stats["categories"][key] = len(val)
                stats["total_iocs"] += len(val)
            elif isinstance(val, dict):
                stats["categories"][key] = len(val)
                stats["total_iocs"] += len(val)
    except Exception:
        pass

    # Check for auto-learned IoCs
    ti_dir = PROJECT_ROOT / "threat_intel"
    custom_path = ti_dir / "custom_iocs.json"
    stats["auto_learned"] = 0
    if custom_path.exists():
        try:
            with open(custom_path, "r") as f:
                custom = json.load(f)
            stats["auto_learned"] = len(custom.get("auto_detected_processes", []))
        except Exception:
            pass

    return jsonify(stats)


@app.route("/api/process-ancestry/<int:pid>")
def api_process_ancestry(pid):
    """Get process ancestry chain for a PID (walks up the parent chain)."""
    if DEMO_MODE:
        return jsonify(get_demo_process_ancestry(pid))

    chain = []
    try:
        import psutil
        current_pid = pid
        for _ in range(10):  # Max depth 10
            try:
                proc = psutil.Process(current_pid)
                chain.append({
                    "pid": proc.pid,
                    "name": proc.name(),
                    "cmdline": " ".join(proc.cmdline())[:200] if proc.cmdline() else proc.name(),
                    "username": proc.username(),
                    "status": proc.status(),
                    "create_time": proc.create_time(),
                })
                current_pid = proc.ppid()
                if current_pid <= 1:
                    chain.append({"pid": current_pid, "name": "init/systemd", "cmdline": "init", "username": "root", "status": "running"})
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break
    except ImportError:
        # Fallback: read from /proc
        current_pid = pid
        for _ in range(10):
            try:
                cmdline = ""
                with open(f"/proc/{current_pid}/cmdline", "rb") as f:
                    cmdline = f.read().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                name = ""
                ppid = 0
                uid = -1
                with open(f"/proc/{current_pid}/status", "r") as f:
                    for line in f:
                        if line.startswith("Name:"):
                            name = line.split(":", 1)[1].strip()
                        elif line.startswith("PPid:"):
                            ppid = int(line.split(":", 1)[1].strip())
                        elif line.startswith("Uid:"):
                            uid = int(line.split(":", 1)[1].strip().split()[0])
                chain.append({"pid": current_pid, "name": name, "cmdline": cmdline[:200] or name, "uid": uid})
                current_pid = ppid
                if current_pid <= 1:
                    chain.append({"pid": current_pid, "name": "init/systemd", "cmdline": "init"})
                    break
            except Exception:
                break

    return jsonify({"pid": pid, "ancestry": chain})


# -------------------------------------------------------------------
# Entry
# -------------------------------------------------------------------
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = "0.0.0.0" if DEMO_MODE else "127.0.0.1"

    print("=" * 60)
    print(" Fileless-XDR Premium Action Center")
    if DEMO_MODE:
        print(" MODE   : ★ DEMO MODE (sample data)")
    print(f" URL    : http://{host}:{port}")
    print(f" Alerts : {ALERTS_DIR}")
    print("=" * 60)

    logging.info("UI started (demo=%s)", DEMO_MODE)
    app.run(host=host, port=port, debug=False)
