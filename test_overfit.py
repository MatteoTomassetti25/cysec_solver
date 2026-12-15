#!/usr/bin/env python3
# Verifica della sezione OVERFIT (quarantena casi specifici):
#  - il registro e' popolato e ogni handler e' (nome, descrizione, callable)
#  - l'handler array-param LFI estrae la flag da un <img src="data:...;base64,...">
#  - NESSUN handler OVERFIT e' agganciato al motore generale _auto_solve
# Run: python3 test_overfit.py -> 'ok'
import base64, re, threading, importlib.util, inspect
from importlib.machinery import SourceFileLoader
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

loader = SourceFileLoader("solver", "/Users/cmdhro/cysec_solver/solver")
spec = importlib.util.spec_from_loader("solver", loader)
solver = importlib.util.module_from_spec(spec)
loader.exec_module(solver)

# 1) registro valido
assert solver.OVERFIT, "registro OVERFIT vuoto"
for name, desc, fn in solver.OVERFIT:
    assert isinstance(name, str) and isinstance(desc, str) and callable(fn)

# 2) quarantena: nessun handler OVERFIT e' chiamato dentro _auto_solve
src = inspect.getsource(solver._auto_solve)
for name, desc, fn in solver.OVERFIT:
    assert fn.__name__ not in src, "handler overfit %s agganciato a _auto_solve!" % fn.__name__

# 3) array-param LFI: mock che mette la flag in <img data:...;base64,...> su id[]=../../flag
FLAG = "flag{0v3rf1t_4rr4y_lfi}"

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = "nope"
        if "id%5B%5D=" in self.path or "id[]=" in self.path:
            if "flag" in self.path:
                b = base64.b64encode(FLAG.encode()).decode()
                body = '<img class="nft" src="data:image/png;base64, %s" />' % b
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(body.encode())

srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

got = set()
grab = solver._grab(got)
# chiama direttamente l'handler array-param LFI
hdl = dict((n, f) for n, d, f in solver.OVERFIT)
fn = next(f for n, d, f in solver.OVERFIT if "array" in n.lower())
fn("http://127.0.0.1:%d/nft?id=1" % port, grab)
srv.shutdown()
assert FLAG in got, "array-lfi non ha estratto la flag: %r" % got
print("ok")
