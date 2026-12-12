#!/usr/bin/env python3
"""Check minimale delle funzioni pure del motore generale (niente rete).
   Esegui:  python3 test_cysec.py"""
import base64
import importlib.util
from importlib.machinery import SourceFileLoader

_loader = SourceFileLoader("cysecmod", "./cysec")
_spec = importlib.util.spec_from_loader("cysecmod", _loader)
m = importlib.util.module_from_spec(_spec)
_loader.exec_module(m)


def test_elevate_bool_role_num():
    assert "true" in m.elevate("false")
    assert "admin" in m.elevate("user")
    assert any(x.isdigit() and int(x) > 1000 for x in m.elevate("5")), "numero -> max"
    assert "0" in m.elevate("10") and "-1" in m.elevate("10"), "numero -> gratis/negativo"
    # base64: dXNlcg== == 'user' -> deve proporre base64 di 'admin'
    assert base64.b64encode(b"admin").decode() in m.elevate("dXNlcg==")


def test_elevate_no_false_positive_on_session_id():
    # un ID di sessione casuale con uno '0' dentro NON deve generare varianti
    assert m._forge_variants("a0b1c2d3e4f5sessionid") == []


def test_fragments():
    html = 'ecco la prima parte della flag: "flag{you_" poi altro'
    js = '/* seconda parte della flag: "in_the_browser}" */'
    assert "flag{you_" in m._fragments(html)
    assert "in_the_browser}" in m._fragments(js)


def test_js_hits_key_and_cipher():
    js = "var s3cr37='ML4czctKUzigEeuR'; AES_decrypt('U2FsdGVkX1aaaaaaaaaaaaaa', s3cr37);"
    hits = dict((k, v) for k, v in m._js_hits(js))
    assert hits.get("s3cr37") == "ML4czctKUzigEeuR"
    assert any(v.startswith("U2FsdGVk") for v in hits.values())


def test_attr_quoted_and_unquoted():
    assert m._attr("<input name=input />", "name") == "input"       # senza apici
    assert m._attr('<input name="user">', "name") == "user"
    assert m._attr("<form method='post'>", "method") == "post"
    assert m._attr("<input type=text>", "value") is None


def test_inventory_form_unquoted_default_get():
    m._cj.clear()
    page = {"url": "http://h/", "status": 200, "headers": {},
            "body": "<form>Input:<input name=input /></form>"}
    inv = m.inventory([page])
    assert len(inv["forms"]) == 1
    f = inv["forms"][0]
    assert f["method"] == "GET"                      # niente method -> GET (default HTML)
    assert ("input", "text", "") in f["fields"]      # attributo senza apici letto


def test_broad_flags_nonstandard():
    assert "CTF{abc_123}" in m._broad_flags("blah CTF{abc_123} blah")   # altro wrapper
    assert "la_mia_flag_segreta" in m._broad_flags("The flag is: la_mia_flag_segreta")
    enc = base64.b64encode(b"flag{dentro_base64}").decode()
    assert "flag{dentro_base64}" in m._broad_flags("token " + enc)       # flag in base64
    assert m._broad_flags("body { color: red; margin: 0 }") == []        # CSS non e' flag


def test_is_fail():
    assert m._is_fail("Invalid username or password!")
    assert m._is_fail("Credenziali errate, riprova")
    assert not m._is_fail("Welcome admin! ROLE: admin")


def test_wordlist_from_site():
    page = {"url": "http://h/login.php", "status": 200, "headers": {},
            "body": '<a href="authenticate.php">x</a><form action="admin/panel.php">'
                    '</form><!-- backup.zip --> <div id="secretArea">'}
    w = m._wordlist([page])
    assert "authenticate.php" in w and "authenticate" in w   # filename e stem
    assert "panel.php" in w                                   # da segmento di path
    assert "backup" in w                                      # token da commento
    assert "secretarea" in w                                  # da id, minuscolo


def test_letters_cred_no_digits():
    c = m._letters_cred()
    assert c.startswith("cysec") and not any(ch.isdigit() for ch in c)


def test_cookie_views_base64():
    v = base64.b64encode(b"2026/12/12-1-pippo").decode()
    views = list(m._cookie_views(v))
    dec = [d for d, _ in views if "pippo" in d]
    assert dec, "deve decodificare il base64 di testo"
    # la ricodifica di uno swap deve ridare base64 valido
    _, reenc = [vw for vw in views if "pippo" in vw[0]][0]
    assert base64.b64decode(reenc("2026/12/12-1-admin") + "==").decode() == "2026/12/12-1-admin"


def test_fill_login_keep_one_submit():
    form = {"action": "/i.php", "method": "POST",
            "fields": [("username", "text", ""), ("password", "password", ""),
                       ("login", "submit", "Log In"), ("register", "submit", "Arruolati")]}
    d = m._fill_login(form, "u", "p", keep=("login", "log in"))
    assert "login" in d and "register" not in d, "con piu' submit, tieni solo quello giusto"
    d2 = m._fill_login(form, "u", "p", keep=("regist", "arruol"))
    assert "register" in d2 and "login" not in d2


def test_tamper_json():
    o = m._tamper_json({"username": "foo", "is_admin": 0})
    assert o["is_admin"] == 1                                   # Useless login
    cart = m._tamper_json({"flag": {"price": 100, "qty": 1, "item_id": 1}})
    assert cart["flag"]["price"] == 1 and cart["flag"]["qty"] == 1  # meme shop (>0)
    assert m._tamper_json({"saldo": 10})["saldo"] == 999999          # ricco
    assert m._tamper_json({"role": "user"})["role"] == "admin"


if __name__ == "__main__":
    import sys
    n = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            n += 1
            print(f"  ok  {name}")
    print(f"\n{n} test passati")
    sys.exit(0)
