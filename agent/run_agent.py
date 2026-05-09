"""
agent/run_agent.py

Unified Fileless-XDR Agent Entrypoint
--------------------------------------
Modes:
  --live    : REAL system monitoring via /proc (DEFAULT on Linux)
  --socket  : eBPF producer socket ingestion (requires producer running)
  --windows : Windows PowerShell ETW ingestion

The live monitor reads REAL processes from /proc — no simulation.
"""

import os
import sys
import time
import argparse
import threading
import platform

from agent.event_normalizer import normalize_event
from agent.event_queue import AGENT_EVENT_QUEUE
from agent.rule_engine import evaluate_events

BASE_DIR = os.path.dirname(__file__)
POLICY_PATH = os.path.join(BASE_DIR, "policies", "default_policy.json")


def main():
    parser = argparse.ArgumentParser(description="Fileless-XDR Agent")
    parser.add_argument(
        "--mode", choices=["live", "socket", "windows"], default=None,
        help="Ingestion mode: live (real /proc monitoring), socket (eBPF producer), windows (ETW)"
    )
    args = parser.parse_args()

    os_type = platform.system().lower()

    # Auto-detect mode
    if args.mode is None:
        if os_type == "linux":
            args.mode = "live"  # Default: REAL monitoring
        elif os_type == "windows":
            args.mode = "windows"
        else:
            print("[agent] unsupported OS", flush=True)
            return

    print("=" * 60, flush=True)
    print("  Fileless-XDR Agent", flush=True)
    print(f"  OS      : {os_type}", flush=True)
    print(f"  Mode    : {args.mode}", flush=True)
    print("=" * 60, flush=True)

    # ----------------------------
    # Start rule engine (ML-integrated)
    # ----------------------------
    threading.Thread(
        target=evaluate_events,
        args=(AGENT_EVENT_QUEUE, POLICY_PATH),
        daemon=True,
    ).start()
    print("[agent] rule engine started (ML-integrated)", flush=True)

    # ----------------------------
    # Start ingestion based on mode
    # ----------------------------
    if args.mode == "live":
        from agent.live_monitor import start_live_monitor
        start_live_monitor()
        print("[agent] ✅ LIVE system monitoring active", flush=True)
        print("[agent]    Monitoring REAL processes from /proc", flush=True)
        print("[agent]    Scanning memory maps for RWX regions", flush=True)
        print("[agent]    Tracking network connections", flush=True)

    elif args.mode == "socket":
        from agent.kernel_ingest_socket import start_socket_listener
        start_socket_listener()
        print("[agent] socket ingestion started (requires producer)", flush=True)

    elif args.mode == "windows":
        from agent.windows_ingest.windows_ingest import start_windows_ingest
        start_windows_ingest()
        print("[agent] Windows telemetry ingestion started", flush=True)

    # ----------------------------
    # Keep alive
    # ----------------------------
    print("\n[agent] Agent is running. Press Ctrl+C to stop.\n", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[agent] stopped", flush=True)


if __name__ == "__main__":
    main()
