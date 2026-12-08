#!/bin/bash
# Es: iptables permette l'accesso alla macchina via SSH (22) e webserver (80,443).
set -euo pipefail

sudo iptables -F
sudo iptables -P INPUT DROP
sudo iptables -P FORWARD DROP
sudo iptables -P OUTPUT ACCEPT

sudo iptables -A INPUT -i lo -j ACCEPT
sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A INPUT -p tcp -m multiport --dports 22,80,443 -j ACCEPT

echo "[+] INPUT: SSH (22) + web (80,443) + loopback + stabilite."
sudo iptables -L INPUT -n --line-numbers
