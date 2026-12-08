#!/bin/bash
# Es: trova tutti gli eseguibili con bit SUID.
set -euo pipefail
# ponytail: '|| true' perche' find esce non-zero sul rumore di permessi/pseudo-fs
# anche quando l'elenco e' corretto; senza, 'set -e' farebbe fallire lo script.
sudo find / -type f -perm -4000 -print 2>/dev/null || true
