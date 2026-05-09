import win32evtlog
import time

SECURITY_LOG = "Security"
PS_LOG = "Microsoft-Windows-PowerShell/Operational"

def read_events(log_name, server="localhost"):
    handle = win32evtlog.OpenEventLog(server, log_name)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    while True:
        events = win32evtlog.ReadEventLog(handle, flags, 0)
        if not events:
            time.sleep(1)
            continue

        for ev in events:
            yield ev
