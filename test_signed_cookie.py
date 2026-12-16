#!/usr/bin/env python3
# Verifica del recupero chiave per i cookie firmati (classe trulyrandomsignature):
#  - chiave debole/nota (HMAC con segreto comune)
#  - chiave da RNG di Python seedato sul tempo d'avvio (brute della finestra+formato)
# Run: python3 test_signed_cookie.py -> 'ok'
import hmac, hashlib, random, string, datetime, calendar
from importlib.machinery import SourceFileLoader
import importlib.util

loader = SourceFileLoader("solver", "/Users/cmdhro/cysec_solver/solver")
spec = importlib.util.spec_from_loader("solver", loader)
solver = importlib.util.module_from_spec(spec)
loader.exec_module(solver)

MSG = "not_admin"

# --- (1) chiave debole nota: HMAC-sha256(key='supersecret', msg) ---
tag1 = hmac.new(b"supersecret", MSG.encode(), hashlib.sha256).hexdigest()
rec1 = solver._recover_mac_key(MSG, tag1, None, None)
assert rec1 and rec1[0] == "hmac" and rec1[2] == "supersecret", rec1
# e la ri-firma di 'admin' con la chiave recuperata deve combaciare
forged = solver._mac("hmac", "sha256", rec1[2], "admin")
assert forged == hmac.new(b"supersecret", b"admin", hashlib.sha256).hexdigest()

# --- (2) chiave da RNG seedato sul tempo d'avvio (come la challenge) ---
server_now = calendar.timegm((2026, 12, 15, 21, 47, 33, 0, 0, 0))
uptime = 5073
start = server_now - uptime
seedstr = datetime.datetime.fromtimestamp(start, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
random.seed(seedstr)
key = "".join(random.choice(string.ascii_lowercase) for _ in range(32))
tag2 = hmac.new(key.encode(), MSG.encode(), hashlib.sha256).hexdigest()
rec2 = solver._recover_mac_key(MSG, tag2, server_now, uptime)
assert rec2 and rec2[0] == "rng:hmac" and rec2[2] == key, rec2

# --- negativo: tag casuale non deve dare falsi positivi ---
assert solver._recover_mac_key(MSG, "0" * 64, server_now, uptime) is None

print("ok")
