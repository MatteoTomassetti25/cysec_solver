#!/usr/bin/env python3
# Verifica brute-PIN con de Bruijn (classe pincode): la sequenza contiene TUTTI i codici di
# L cifre come sottostringa, ed e' molto piu' corta della concatenazione. Run -> 'ok'.
from importlib.machinery import SourceFileLoader
import importlib.util

loader = SourceFileLoader("solver", "/Users/cmdhro/cysec_solver/solver")
spec = importlib.util.spec_from_loader("solver", loader)
solver = importlib.util.module_from_spec(spec)
loader.exec_module(solver)

for L in (3, 4):
    s = solver._de_bruijn(10, L)
    assert len(s) == 10 ** L + L - 1, (L, len(s))
    assert all(("%0*d" % (L, i)) in s for i in range(10 ** L)), "manca un codice a %d cifre" % L
    assert len(s) < 10 ** L * L, "non piu' corta della concatenazione"   # compattezza

# _PIN_FIELD riconosce i nomi di campo pin/code, non 'username'
assert solver._PIN_FIELD.search("pincode") and solver._PIN_FIELD.search("otp")
assert not solver._PIN_FIELD.search("username")
print("ok")
