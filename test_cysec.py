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
