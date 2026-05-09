"""
Windows Event Log ingestion for Fileless-XDR
Monitors process creation and PowerShell abuse
"""

import time
import win32evtlog
import win32con
from agent.event_queue import AGENT_EVENT_QUEUE

CHANNEL = "Security"
EVENT_ID_PROCESS_CREATE = 4688

def parse_event(record):
    data = record.StringInserts or []
    cmdline = data[-1] if len(data) > 8 else ""

    evt = {
        "source": "windows-eventlog",
        "type": "proc",
        "pid": None,
        "ppid": None,
        "image": data[5] if len(data) > 5 else None,
        "cmdline": cmdline,
        "rwx_regions": 0,
        "unbacked_exec_pages": 0,
        "timestamp": time.time(),
    }

    AGENT_EVENT_QUEUE.put(evt)

def start_windows_event_listener():
    server = None
    logtype = CHANNEL
    handle = win32evtlog.OpenEventLog(server, logtype)

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    print("[windows-ingest] listening for process creation events", flush=True)

    while True:
        events = win32evtlog.ReadEventLog(handle, flags, 0)
        if events:
            for event in events:
                if event.EventID == EVENT_ID_PROCESS_CREATE:
                    parse_event(event)
        time.sleep(0.5)
