#!/usr/bin/env python3
# Verifica l'handler OVERFIT 'wget -i option-injection' end-to-end contro un MOCK della
# challenge (emula: wget scarica l'URL .jpg; '-ipayload.jpg' = wget -i legge gli URL nel file
# e scarica la webshell; GET sol.php?c=... esegue). Prova che l'orchestrazione a 2 passi + RCE
# recupera la flag. L'exploit reale e' gia' stato verificato live su maledettabiondi.
# Run: python3 test_wget_iopt.py -> 'ok'
import re, threading, urllib.request, importlib.util
from importlib.machinery import SourceFileLoader
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

loader = SourceFileLoader("solver", "/Users/cmdhro/cysec_solver/solver")
spec = importlib.util.spec_from_loader("solver", loader)
solver = importlib.util.module_from_spec(spec); loader.exec_module(solver)

STORE, HASH = {}, "deadbeefdeadbeefdeadbeefdeadbeef"
CHARSET = re.compile(r"[^A-Za-z.\/0-9:-]")
FORM = ("<html><body><form action='/' method='POST'>"
        "<input type='text' name='ricetta'><input type='submit' name='submit'></form></body></html>")

def fetch(u):
    try:
        return urllib.request.urlopen(u, timeout=4).read()
    except Exception:
        return b""

class Chall(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, body, code=200):
        self.send_response(code); self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else body.encode())
    def do_GET(self):
        path = self.path.split("?", 1)[0].lstrip("/")
        if path.startswith("uploads/%s/" % HASH):
            name = path.split("/")[-1]
            if name == "sol.php":                           # emula system($_GET['c'])
                q = self.path.split("?", 1)[1] if "?" in self.path else ""
                cmd = urllib.parse.parse_qs(q).get("c", [""])[0]
                return self._send(b"flag{mock_wget_rce}\n" if "flag" in cmd else b"")
            return self._send(STORE.get(name, b""), 200 if name in STORE else 404)
        return self._send(FORM)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        data = urllib.parse.parse_qs(self.rfile.read(n).decode())
        ricetta = data.get("ricetta", [""])[0]
        if ricetta == "-ipayload.jpg":                      # wget -i: scarica gli URL nel file
            for line in STORE.get("payload.jpg", b"").decode().splitlines():
                if line.strip():
                    STORE[line.rsplit("/", 1)[-1]] = fetch(line.strip())
            return self._send(FORM)
        if ricetta.startswith("http") and ricetta.endswith(".jpg") and not CHARSET.search(ricetta):
            STORE[ricetta.rsplit("/", 1)[-1]] = fetch(ricetta)   # wget scarica
            link = "uploads/%s/%s" % (HASH, ricetta.rsplit("/", 1)[-1])
            return self._send("<a href='%s'>file</a>%s" % (link, FORM))
        return self._send("Non ci provare!" + FORM)

srv = ThreadingHTTPServer(("127.0.0.1", 0), Chall)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

got = set()
fn = next(f for n, d, f in solver.OVERFIT if "wget" in n.lower())
fn("http://127.0.0.1:%d/" % port, solver._grab(got))
srv.shutdown()
assert any("flag{mock_wget_rce}" in g for g in got), "RCE non ha recuperato la flag: %r" % got
print("ok")
