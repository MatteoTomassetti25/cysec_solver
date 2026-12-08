#!/bin/bash
# Es: /var/log leggibile solo da root.
set -euo pipefail
sudo chown root:root /var/log
sudo chmod 700 /var/log
# ponytail: 700 e' stretto come chiede l'esercizio; alcuni demone con utente dedicato
# che scrivono in sottocartelle proprie non sono toccati (hanno i loro permessi).
echo "[+] /var/log -> $(stat -c '%A %U:%G' /var/log)"
