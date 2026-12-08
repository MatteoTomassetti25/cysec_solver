#!/bin/bash
# Es: sudo permette a un utente di eseguire SOLO un comando specifico (nmap).
set -euo pipefail
USER_NAME="${1:-studente}"
CMD="${2:-/usr/bin/nmap}"

echo "$USER_NAME ALL=(ALL) NOPASSWD: $CMD" | sudo tee /etc/sudoers.d/only-nmap >/dev/null
sudo chmod 440 /etc/sudoers.d/only-nmap
sudo visudo -cf /etc/sudoers.d/only-nmap   # fallisce se la sintassi e' errata

echo "[+] $USER_NAME puo' ora eseguire solo: sudo $CMD"
