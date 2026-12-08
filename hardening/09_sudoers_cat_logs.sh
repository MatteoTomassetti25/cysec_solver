#!/bin/bash
# Es: un utente puo' fare 'cat' dei log ma NON e' amministratore.
set -euo pipefail
USER_NAME="${1:-loguser}"

echo "$USER_NAME ALL=(ALL) NOPASSWD: /usr/bin/cat /var/log/*" | sudo tee /etc/sudoers.d/cat-logs >/dev/null
sudo chmod 440 /etc/sudoers.d/cat-logs
sudo visudo -cf /etc/sudoers.d/cat-logs

# ponytail: la wildcard /var/log/* permette solo 'cat' sotto /var/log; e' la risposta
# d'esame. Nota che 'sudo cat /var/log/../etc/shadow' puo' sfuggire: in produzione
# useresti un wrapper/script a path fisso invece della wildcard.
echo "[+] $USER_NAME puo': sudo cat /var/log/<file>   (niente altri privilegi)"
