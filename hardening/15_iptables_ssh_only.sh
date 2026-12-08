#!/bin/bash
# Es: iptables permette l'accesso alla macchina SOLO via SSH (TCP 22).
set -euo pipefail

sudo iptables -F
sudo iptables -P INPUT DROP
sudo iptables -P FORWARD DROP
sudo iptables -P OUTPUT ACCEPT

sudo iptables -A INPUT -i lo -j ACCEPT
sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 22 -j ACCEPT

echo "[+] INPUT: solo SSH (22) + loopback + connessioni gia' stabilite."
sudo iptables -L INPUT -n --line-numbers
