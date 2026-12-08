#!/bin/bash
# Es: trova tutti gli eseguibili con bit SGID.
set -euo pipefail
# ponytail: '|| true' (vedi 03): find esce non-zero sul rumore di permessi.
sudo find / -type f -perm -2000 -print 2>/dev/null || true
