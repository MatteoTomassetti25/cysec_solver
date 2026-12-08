#!/bin/bash
# Es: crea un utente la cui password scade ogni giorno.
set -euo pipefail
USER_NAME="${1:-dailyuser}"

sudo useradd -m "$USER_NAME" 2>/dev/null || echo "[*] $USER_NAME esiste gia'"
sudo chage -M 1 "$USER_NAME"      # eta' massima password = 1 giorno

echo "[+] Policy scadenza:"
sudo chage -l "$USER_NAME" | grep -i 'Maximum'
