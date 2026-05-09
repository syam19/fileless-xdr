"""kernel_ingest.py
- Reads kernel-sent events via a device file (simulated here).
- Normalizes events into the agent event schema and pushes to the rule engine.
"""

import json
import threading
import queue
import time
import os

# shared queue to push normalized events into the agent
from agent.event_queue import AGENT_EVENT_QUEUE



def read_simulated_kernel_events(sim_path, out_queue):
    """Simulated event reader:
       This reads newline-delimited JSON lines from sim_path and emits them into out_queue.
       Later, this will be replaced by real device reads (win: CreateFile + ReadFile; linux: netlink/eBPF user socket).
    """
    if not os.path.exists(sim_path):
        print(f"[kernel_ingest] simulation file {sim_path} not found")
        return

    with open(sim_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except Exception as e:
                print("[kernel_ingest] bad json line:", e, "line:", line)
                continue
            evt = normalize_kernel_event(raw)
            out_queue.put(evt)
            # simulate near-real-time arrival
            time.sleep(0.1)


def normalize_kernel_event(raw_evt):
    """Minimal normalization: map kernel keys to agent schema.

    Example expected input:
    {
      "type":"proc",
      "pid":123,
      "ppid":1,
      "image":"C:\\Windows\\System32\\powershell.exe",
      "cmdline":"-EncodedCommand ...",
      "rwx_regions": 2,
      "unbacked_exec_pages": 1,
      "ts": 1690000000
    }
    """
    evt = {}
    evt["source"] = "kernel"
    evt["type"] = raw_evt.get("type", "unknown")
    evt["pid"] = raw_evt.get("pid")
    evt["ppid"] = raw_evt.get("ppid")
    evt["image"] = raw_evt.get("image")
    evt["cmdline"] = raw_evt.get("cmdline")
    # kernel-specific signals
    evt["rwx_regions"] = int(raw_evt.get("rwx_regions", 0) or 0)
    evt["unbacked_exec_pages"] = int(raw_evt.get("unbacked_exec_pages", 0) or 0)
    evt["timestamp"] = raw_evt.get("ts", time.time())
    return evt


def start_simulator_listener(sim_path, out_queue):
    """Start a background thread that reads simulated events."""
    t = threading.Thread(
        target=read_simulated_kernel_events, args=(sim_path, out_queue), daemon=True
    )
    t.start()
    return t


if __name__ == "__main__":
    simfile = os.path.join(os.path.dirname(__file__), "..", "tests", "sample_events.json")
    start_simulator_listener(simfile, AGENT_EVENT_QUEUE)
    # print events as they arrive
    while True:
        try:
            evt = AGENT_EVENT_QUEUE.get(timeout=5)
            print("[kernel_ingest] event:", evt)
        except queue.Empty:
            print("[kernel_ingest] no more events")
            break
