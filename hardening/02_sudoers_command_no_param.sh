#!/bin/bash
# Es: sudo permette "nmap" ma NON "nmap <qualsiasi parametro>".
# In sudoers, il comando seguito da "" significa "nessun argomento ammesso".
set -euo pipefail
USER_NAME="${1:-studente}"
CMD="${2:-/usr/bin/nmap}"

echo "$USER_NAME ALL=(ALL) NOPASSWD: $CMD \"\"" | sudo tee /etc/sudoers.d/nmap-noargs >/dev/null
sudo chmod 440 /etc/sudoers.d/nmap-noargs
sudo visudo -cf /etc/sudoers.d/nmap-noargs

# ponytail: "" = esattamente zero argomenti (blocca -p e tutto il resto).
# Per "qualsiasi arg TRANNE -p" serve invece una regex/wildcard negata, molto piu' fragile.
echo "[+] Ammesso: sudo nmap   |   Negato: sudo nmap -p ..."
