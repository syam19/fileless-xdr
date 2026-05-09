"""dashboard.py – simple CLI to browse alerts."""
import os, json, time
ALERTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "alerts"))

def list_alerts(limit=10):
    files = sorted(os.listdir(ALERTS_DIR), reverse=True)[:limit]
    for f in files:
        with open(os.path.join(ALERTS_DIR, f), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        print(f"{data['incident_id']:25} | {data['severity']:8} | {data['event']['image']}")

if __name__ == "__main__":
    print("=== Recent Alerts ===")
    list_alerts()
