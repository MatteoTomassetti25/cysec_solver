#!/usr/bin/env python3
# Verifica [D]: ricostruzione di un segreto validato lato client da confronti
# t.charCodeAt(i) === <aritmetica costante> (classe flag-pass). Esercita anche lo XOR
# (in JS '^' e' XOR, non potenza) e la divisione float. Run: python3 test_charcode.py -> 'ok'
from importlib.machinery import SourceFileLoader
import importlib.util

loader = SourceFileLoader("solver", "/Users/cmdhro/cysec_solver/solver")
spec = importlib.util.spec_from_loader("solver", loader)
solver = importlib.util.module_from_spec(spec)
loader.exec_module(solver)

TOKEN = "8f3a9c2b-1d4e"   # finto UUID-ish

# genero per ogni carattere un'espressione DIVERSA che vale il suo codice ASCII:
#  - XOR con maschera e ri-XOR: (c ^ 85) ^ 85 == c   (testa che ^ sia XOR)
#  - divisione: (c*30)/30 == c                        (testa / float)
#  - somma/sottrazione:  (c + 7) - 7
clauses = []
for i, ch in enumerate(TOKEN):
    c = ord(ch)
    if i % 3 == 0:
        e = "(((%d ^ 85)) ^ 85)" % c
    elif i % 3 == 1:
        e = "(((%d * 30)) / 30)" % c
    else:
        e = "(((%d + 7)) - 7)" % c
    clauses.append("t.charCodeAt(%d) === %s" % (i, e))
js = "function check(t){ if(" + " && ".join(clauses) + "){return true} return false }"

out = solver._reconstruct_charcode_secrets(js)
assert TOKEN in out, "ricostruzione fallita: %r (atteso %r)" % (out, TOKEN)

# il ricostruttore non deve inventare segreti dove non ci sono confronti charCodeAt
assert solver._reconstruct_charcode_secrets("var x = 5; console.log('hello');") == [], "falso positivo"

# _eval_const: XOR e divisione come JS, e niente nomi/chiamate
assert solver._eval_const("(29 ^ 93)") == 64
assert solver._eval_const("((29 ^ 93) / 8) + 48") == 56.0   # 'fromCharCode(56)' = '8'
assert solver._eval_const("idx") is None                     # variabile -> rifiutata
assert solver._eval_const("__import__('os').system('x')") is None
print("ok")
