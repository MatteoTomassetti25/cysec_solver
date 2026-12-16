#!/usr/bin/env python3
# ponytail: unico check per la logica non banale aggiunta (magic-hash loose ==).
# Importa il solver (ha guardia __main__, l'import non lancia il tool) e verifica
# che _magic_md5 trovi un punto fisso valido: input e md5 troncato entrambi '0e'+cifre.
import hashlib, re, importlib.machinery, importlib.util, sys

_l = importlib.machinery.SourceFileLoader("solv", "solver")
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("solv", _l))
sys.modules["solv"] = m
_l.exec_module(m)

def test_magic_md5():
    x = m._magic_md5(24)
    assert x is not None, "nessun punto fisso trovato entro il cap"
    h = hashlib.md5(x.encode()).hexdigest()[:24]
    # PHP loose '==': due stringhe '0e'+cifre valgono entrambe 0.0 -> uguali
    assert re.fullmatch(r"0e\d+", x) and re.fullmatch(r"0e\d+", h), (x, h)

if __name__ == "__main__":
    test_magic_md5()
    print("ok")
