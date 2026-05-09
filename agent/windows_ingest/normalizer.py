import time

def normalize_process_event(ev):
    data = {
        "source": "windows",
        "type": "proc",
        "pid": None,
        "ppid": None,
        "image": None,
        "cmdline": "",
        "rwx_regions": 0,
        "unbacked_exec_pages": 0,
        "timestamp": time.time(),
    }

    try:
        strings = ev.StringInserts or []
        if len(strings) > 5:
            data["image"] = strings[5]
            data["cmdline"] = strings[-1]
    except Exception:
        pass

    return data
