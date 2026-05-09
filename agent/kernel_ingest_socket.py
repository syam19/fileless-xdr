#!/usr/bin/env python3
"""
Linux kernel socket ingestion
"""

import socket
import json
import threading

from agent.event_queue import AGENT_EVENT_QUEUE
from agent.event_normalizer import normalize_event

SOCKET_PATH = "/tmp/fileless_xdr_kernel.sock"

def _listen():
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(SOCKET_PATH)
    print("[ingest] connected to producer", flush=True)

    buf = b""
    while True:
        data = sock.recv(4096)
        if not data:
            continue

        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            try:
                raw_evt = json.loads(line.decode())
                evt = normalize_event(raw_evt)
                if evt:
                    AGENT_EVENT_QUEUE.put(evt)
            except Exception:
                continue

def start_socket_listener():
    threading.Thread(target=_listen, daemon=True).start()
