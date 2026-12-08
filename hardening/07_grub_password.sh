#!/bin/bash
# Es: password a GRUB per impedire l'avvio con parametri del kernel non standard.
# Boot normale resta libero (--unrestricted); modificare la entry ('e') richiede login.
set -euo pipefail
GRUB_USER="${1:-grubadmin}"
GRUB_PASS="${2:-ExamGrub123!}"

# Hash PBKDF2 in modo non interattivo (la password viene chiesta due volte).
HASH=$(printf '%s\n%s\n' "$GRUB_PASS" "$GRUB_PASS" \
    | sudo grub-mkpasswd-pbkdf2 | awk '/grub\.pbkdf2/{print $NF}')

sudo tee /etc/grub.d/40_custom >/dev/null <<EOF
#!/bin/sh
exec tail -n +3 \$0
set superusers="${GRUB_USER}"
password_pbkdf2 ${GRUB_USER} ${HASH}
EOF
sudo chmod 755 /etc/grub.d/40_custom

# Rendi le entry di boot avviabili senza password (solo l'EDIT richiede auth).
sudo sed -i 's/\(CLASS="[^"]*\)"/\1 --unrestricted"/' /etc/grub.d/10_linux

sudo update-grub
# ponytail: con superusers settato e senza --unrestricted ANCHE il boot chiederebbe la pw.
echo "[+] GRUB protetto. Utente: ${GRUB_USER}. Boot normale OK, edit kernel param bloccato."
