#!/bin/bash
# Es: blocca tutto il traffico Internet in uscita (gli utenti non navigano)
# ma il webserver resta funzionante (puo' rispondere su 80,443).
set -euo pipefail

sudo iptables -F
sudo iptables -P INPUT ACCEPT
sudo iptables -P FORWARD DROP
sudo iptables -P OUTPUT DROP

# Uscita: solo loopback e risposte a connessioni entranti gia' stabilite.
sudo iptables -A OUTPUT -o lo -j ACCEPT
sudo iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Entrata: il webserver accetta nuove connessioni su 80/443.
sudo iptables -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT

# ponytail: navigare = aprire connessioni in USCITA -> bloccato (DNS/apt inclusi,
# e' voluto). Il webserver serve risposte via regola ESTABLISHED in OUTPUT.
echo "[+] Navigazione in uscita bloccata; webserver 80/443 operativo."
sudo iptables -L OUTPUT -n --line-numbers
