#!/bin/bash
# Es: PAM impone requisiti minimi password: >=8 caratteri, maiuscole, minuscole, simboli.
set -euo pipefail

sudo apt-get update -qq
sudo apt-get install -y libpam-pwquality

sudo tee /etc/security/pwquality.conf >/dev/null <<'EOF'
minlen = 8
ucredit = -1
lcredit = -1
ocredit = -1
EOF
# ucredit/lcredit/ocredit = -1  -> richiesto ALMENO 1 maiuscola, 1 minuscola, 1 simbolo.

# Assicura che PAM usi pam_pwquality in fase di cambio password.
if ! grep -q pam_pwquality /etc/pam.d/common-password; then
    echo "[!] pam_pwquality non attivo in common-password: eseguo pam-auth-update"
    sudo pam-auth-update --package
fi

echo "[+] Policy password attiva. Verifica (da root) con:  echo 'Weak' | pwscore"
