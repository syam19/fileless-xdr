"""
agent/windows_ingest/windows_ingest.py

Windows Telemetry Ingestion
---------------------------
- Launches PowerShell collector
- Streams JSON events via stdout
- Pushes normalized events into AGENT_EVENT_QUEUE
"""

import subprocess
import threading
import time
import json
import os
import sys

from agent.event_queue import AGENT_EVENT_QUEUE


BASE_DIR = os.path.dirname(__file__)
PS_COLLECTOR = os.path.join(BASE_DIR, "powershell_collector.ps1")


def _powershell_stream():
    """
    Launch PowerShell collector and stream JSON events
    """
    cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", PS_COLLECTOR
    ]

    try:
        ps = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1
        )
    except Exception as e:
        print("[windows_ingest] failed to start PowerShell:", e, flush=True)
        return

    for line in ps.stdout:
        line = line.strip()
        if not line:
            continue

        try:
            evt = json.loads(line)
            AGENT_EVENT_QUEUE.put(evt)
        except Exception:
            # silently ignore malformed lines
            continue


def start_windows_ingest():
    """
    Start Windows ingestion thread
    """
    t = threading.Thread(
        target=_powershell_stream,
        daemon=True
    )
    t.start()
    print("[windows_ingest] PowerShell telemetry active", flush=True)
