import socket, json, time, uuid, base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

SOCKET="/tmp/fileless_xdr_kernel.sock"
KEY="certs/signing_key.pem"

priv = serialization.load_pem_private_key(open(KEY,"rb").read(), None)

def sign(b): return base64.b64encode(priv.sign(b, ec.ECDSA(hashes.SHA256())))

s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.connect(SOCKET)
print("connected to agent socket")

for t in ["mprotect","ptrace"]:
    evt={"type":t,"addr":"0xdead","len":"4096","prot":"5",
         "timestamp":time.time(),"nonce":str(uuid.uuid4())}
    b=json.dumps(evt,separators=(',',':')).encode()
    s.sendall(sign(b)+b" "+b+b"\n")
    time.sleep(1)
print("done")
