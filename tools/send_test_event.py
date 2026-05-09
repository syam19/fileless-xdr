
"""
Signed test event sender for Fileless-XDR
Usage: python3 tools/send_test_event.py
"""
import os, sys, socket, json, time, base64, secrets, traceback
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
KEY_PATH = ROOT / "certs" / "signing_key.pem"
SOCKET = "/tmp/fileless_xdr_kernel.sock"

def load_privkey(path: Path):
    if not path.exists():
        raise FileNotFoundError(f"private key not found: {path}")
    data = path.read_bytes()
    return serialization.load_pem_private_key(data, password=None)

def build_event():
    return {
        "type": "proc",
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "image": "/usr/bin/python3",
        "cmdline": "-c test-signed-event",
        "rwx_regions": 2,
        "unbacked_exec_pages": 1,
        "timestamp": time.time(),
        "nonce": secrets.token_hex(8)
    }

def sign_event(priv, body_bytes: bytes) -> str:
    sig = priv.sign(body_bytes, ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode("ascii")

def send_event(sock_path, line_bytes):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall(line_bytes)
    s.close()

def main():
    print("[send] building event")
    evt = build_event()
    body = json.dumps(evt, separators=(",", ":")).encode("utf-8")

    try:
        priv = load_privkey(KEY_PATH)
    except Exception as e:
        print("[send] failed to load key:", e)
        sys.exit(2)

    sig = sign_event(priv, body)
    line = (sig + " " + body.decode() + "\n").encode("utf-8")

    send_event(SOCKET, line)
    print("sent signed event ->", evt["image"], "pid", evt["pid"])

if __name__ == "__main__":
    main()
