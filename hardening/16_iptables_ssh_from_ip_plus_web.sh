#!/bin/bash
# Es: SSH (22) solo dall'IP 1.2.3.4, webserver (80,443) da qualunque IP.
set -euo pipefail
SSH_IP="${1:-1.2.3.4}"

sudo iptables -F
sudo iptables -P INPUT DROP
sudo iptables -P FORWARD DROP
sudo iptables -P OUTPUT ACCEPT

sudo iptables -A INPUT -i lo -j ACCEPT
sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A INPUT -p tcp -s "$SSH_IP" --dport 22 -j ACCEPT
sudo iptables -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT

echo "[+] SSH solo da ${SSH_IP}; web 80/443 da chiunque."
sudo iptables -L INPUT -n --line-numbers
