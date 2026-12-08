# cysec_solver

Risolutore da terminale per la prova pratica di cybersecurity (web + hardening).
Zero installazione: `cysec` usa **solo** la libreria standard di Python 3.

## Contenuto

- **`cysec`** — tool TUI web security (SQLi, XSS, Cmd Injection, LFI, SSRF, brute
  force, decoder, port scan, recon, cookie/JWT, race/timing). Un file, stdlib pura.
- **`hardening/`** — 18 script bash per gli esercizi di hardening su Debian 13
  (sudoers, SUID/SGID, systemd, PAM, GRUB, iptables, docker privesc, ...).

## Uso rapido

```bash
# web solver (serve solo python3, gia' presente su Debian 13)
chmod +x cysec && ./cysec

# hardening (uno script per esercizio, dalla home, con sudo)
chmod +x hardening/*.sh
./hardening/03_find_suid.sh
```

Nei tool di injection usa il marcatore `FUZZ` nel punto dell'URL/POST dove va il
payload, es: `http://host/page?id=FUZZ`.

> Prima di provare gli script hardening sulla VM d'esame fai uno **snapshot
> VirtualBox**: alcuni sono irreversibili (iptables, GRUB, permessi /var/log).
