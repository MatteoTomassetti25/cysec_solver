#!/usr/bin/env python3
# Mock fedele della classe "SQLi in campo di cookie base64-JSON riflesso" (tipo Sn4ck):
# cookie login=base64({"ID":n}) -> query 'SELECT username FROM users WHERE id=<ID>' con
# concatenazione -> UNION-based, output riflesso in 'Welcome X!'. Emula un MySQL abbastanza
# da esercitare attack_cookie_sqli + _union_probe (rilevazione colonne, information_schema, dump).
# Run: python3 test_cookie_sqli.py   -> stampa 'ok' se estrae la flag.
import base64, json, re, threading, importlib.util
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG = "flag{c00k13_js0n_sqli_pwn3d}"
SCHEMA = "users:id,users:username,here_is_the_flag:flag"

def emulate(idval):
    """Emula l'esecuzione di: SELECT username FROM users WHERE id = <idval>."""
    s = str(idval)
    m = re.search(r'(?i)UNION\s+SELECT\s+(.*?)\s*-- -', s)
    if not m:                                   # query base: solo un id reale matcha
        return "alice" if s.strip() in ("1", "2") else ""
    sel = m.group(1)
    parts = re.split(r'(?i)\s+FROM\s+', sel, maxsplit=1)
    collist = parts[0]
    fromc = parts[1] if len(parts) > 1 else ""
    if "group_concat(table_name" in collist:    # enumerazione schema
        return SCHEMA
    if "here_is_the_flag" in fromc:             # dump dalla tabella flag
        return FLAG
    vals = []                                   # marker calcolati a*b
    for part in collist.split(","):
        mm = re.fullmatch(r'\s*(\d+)\*(\d+)\s*', part)
        if mm:
            vals.append(str(int(mm.group(1)) * int(mm.group(2))))
    return ",".join(vals)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        cookies = dict(re.findall(r'(\w+)=([^;]+)', self.headers.get("Cookie", "")))
        body = "<html>home</html>"
        set_cookie = None
        if self.path.startswith("/home.php") or self.path == "/":
            if self.path == "/":
                set_cookie = "login=" + base64.b64encode(b'{"ID":1}').decode()
            login = cookies.get("login", "")
            try:
                obj = json.loads(base64.b64decode(login + "==="))
                body = "<html>Welcome %s!</html>" % emulate(obj.get("ID", ""))
            except Exception:
                body = "<html>login</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(body.encode())

srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

from importlib.machinery import SourceFileLoader
loader = SourceFileLoader("solver", "/Users/cmdhro/cysec_solver/solver")
spec = importlib.util.spec_from_loader("solver", loader)
solver = importlib.util.module_from_spec(spec)
loader.exec_module(solver)

base = "http://127.0.0.1:%d/" % port
solver.http(base)                                # GET / -> Set-Cookie login nel _cj
got = set()
solver.attack_cookie_sqli(base, got)
srv.shutdown()
assert any(FLAG in g for g in got), "flag non estratta: %r" % (got,)
print("ok")
