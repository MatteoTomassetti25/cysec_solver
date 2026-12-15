#!/usr/bin/env python3
# Check per attack_admin_seed: mock in-process della classe "bootstrap admin + username
# duplicato" (tipo ziofrank). /admin/init crea admin e rivela lo username; is_admin usa
# LIMIT 1 senza ORDER BY (riga admin), login usa ORDER BY id DESC (la nostra pw). Il solver
# deve: chiamare il bootstrap, registrare lo stesso username, loggarsi -> flag in home.
import http.server, urllib.parse, secrets, re, threading, importlib.machinery, importlib.util, sys

USERS, SESS = [], {}
FLAG = "flag{m0ck_dup_us3rn4m3_pwn3d}"
FORM = b"<form method=POST action=%s><input name=username><input name=password type=password></form>"


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body=b"", hdr=None):
        self.send_response(code)
        for k, v in (hdr or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        p = urllib.parse.urlsplit(self.path).path
        if p == "/login.html": return self._send(200, FORM % b"/login")
        if p == "/register.html": return self._send(200, FORM % b"/register")
        if p == "/":
            m = re.search(r'sid=([0-9a-f]+)', self.headers.get("Cookie", "")); s = SESS.get(m.group(1) if m else "")
            if not s: return self._send(302, b"", {"Location": "/login.html"})
            return self._send(200, (f"La flag e' {FLAG}" if s["is_admin"] else "Nope").encode())
        return self._send(404, b"404 page not found")
    def do_POST(self):
        p = urllib.parse.urlsplit(self.path).path
        d = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode())
        if p == "/admin/init":
            u = "admin-" + secrets.token_hex(8)
            USERS.append({"id": len(USERS)+1, "username": u, "password": secrets.token_hex(8), "is_admin": 1})
            return self._send(200, ('{"username":"%s"}' % u).encode())
        if p == "/register":
            USERS.append({"id": len(USERS)+1, "username": d.get("username", [""])[0],
                          "password": d.get("password", [""])[0], "is_admin": 0})
            return self._send(302, b"", {"Location": "/login.html"})
        if p == "/login":
            un, pw = d.get("username", [""])[0], d.get("password", [""])[0]
            if [r for r in sorted(USERS, key=lambda r: -r["id"]) if r["username"] == un and r["password"] == pw]:
                first = next((r for r in USERS if r["username"] == un), None)      # LIMIT 1 senza ORDER BY
                sid = secrets.token_hex(8); SESS[sid] = {"is_admin": bool(first and first["is_admin"])}
                return self._send(302, b"", {"Location": "/", "Set-Cookie": f"sid={sid}; Path=/"})
            return self._send(302, b"", {"Location": "/login.html?error"})
        return self._send(404, b"404 page not found")


def main():
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/"
    ld = importlib.machinery.SourceFileLoader("solv", "solver")
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("solv", ld)); sys.modules["solv"] = m
    ld.exec_module(m)
    for g in (m.SRC_FOUND, m._SRC_SECRETS, m.SEEN, m._cj):
        g.clear()
    pages = m.crawl(base)[0]; inv = m.inventory(pages)
    got = set(); m.attack_admin_seed(base, pages, inv, got)
    srv.shutdown()
    assert FLAG in got, f"attack_admin_seed non ha trovato la flag: {got}"
    print("ok")


if __name__ == "__main__":
    main()
