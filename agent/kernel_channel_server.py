
"""
kernel_channel_server.py
Simulated kernel sending signed JSON events over Unix domain socket.
Now with auto-reconnect + graceful BrokenPipe handling.
"""
import socket, json, os, time, random, hmac, hashlib, traceback

SOCKET_PATH = "/tmp/fileless_xdr_kernel.sock"
SHARED_SECRET = os.environ.get("XDR_SHARED_SECRET", "changeme-generate-a-real-key").encode()

EVENTS = [
    {"type":"proc","pid":101,"ppid":1,"image":"C:\\Windows\\System32\\notepad.exe","cmdline":"","rwx_regions":0,"unbacked_exec_pages":0},
    {"type":"proc","pid":202,"ppid":1,"image":"C:\\Windows\\System32\\powershell.exe","cmdline":"-EncodedCommand aGVsbG8=","rwx_regions":1,"unbacked_exec_pages":0},
    {"type":"proc","pid":303,"ppid":202,"image":"C:\\Windows\\Temp\\evil.dll","cmdline":"","rwx_regions":3,"unbacked_exec_pages":2}
]

def sign(msg:bytes)->str:
    return hmac.new(SHARED_SECRET,msg,hashlib.sha256).hexdigest()

def make_line(evt:dict)->bytes:
    b=json.dumps(evt,separators=(',',':')).encode()
    return sign(b).encode()+b" "+b+b"\n"

def serve():
    while True:
        try:
            if os.path.exists(SOCKET_PATH):
                os.remove(SOCKET_PATH)
            s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            s.bind(SOCKET_PATH); s.listen(1)
            print(f"[kernel-sim] waiting for agent on {SOCKET_PATH} ...")
            conn,_=s.accept(); print("[kernel-sim] agent connected.")
            while True:
                evt=random.choice(EVENTS).copy()
                evt["ts"]=time.time()
                line=make_line(evt)
                try:
                    conn.sendall(line)
                    print(f"[kernel-sim] sent: {evt['image']}")
                except BrokenPipeError:
                    print("[kernel-sim] pipe closed — waiting for reconnection.")
                    break
                time.sleep(random.uniform(0.4,1.2))
        except KeyboardInterrupt:
            print("[kernel-sim] stopped by user"); break
        except Exception as e:
            print("[kernel-sim] error:",e); traceback.print_exc()
            time.sleep(1)
        finally:
            try: conn.close()
            except: pass
            try: s.close()
            except: pass
            if os.path.exists(SOCKET_PATH): os.remove(SOCKET_PATH)
            print("[kernel-sim] restart loop in 1 s ..."); time.sleep(1)

if __name__=="__main__": serve()
