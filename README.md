# cysec_solver

Risolutore da terminale per la prova pratica di cybersecurity (web + hardening).
Zero installazione: `cysec` usa **solo** la libreria standard di Python 3.

## Contenuto

- **`cysec`** — 12 tool web security (sqli, xss, cmdi, lfi, ssrf, csrf, brute,
  decode, scan, recon, cookie/JWT, race). Un file, stdlib pura, nessuna dipendenza.
- **`hardening/`** — 18 script bash per gli esercizi di hardening su Debian 13
  (sudoers, SUID/SGID, systemd, PAM, GRUB, iptables, docker privesc, ...).

## Uso rapido

```bash
chmod +x cysec                 # serve solo python3 (gia' su Debian 13)
./cysec                        # menu interattivo
./cysec http://host/           # analisi automatica: dai l'URL, ti da' tutto
./cysec sqli 'http://host/page?id=1'   # singolo tool
```

**`auto`** (basta l'URL): header di sicurezza presenti/mancanti, cookie con i
loro flag (Secure, HttpOnly, SameSite) e warning su quelli mancanti, decodifica
JWT/base64 del valore, sessione, form con metodo/campi e rilevazione token
anti-CSRF, commenti e campi nascosti, path interessanti, flag nel body.

Altri esempi diretti:

```bash
./cysec recon  http://host/
./cysec lfi    'http://host/get?file=x' /etc/passwd
./cysec scan   host 1-1024
./cysec decode 'ZmxhZ3t...'
```

**Auto-FUZZ:** se l'URL ha dei parametri, i tool di injection iniettano da soli
in ciascuno — funziona su esercizi nuovi senza modifiche. Per puntare un punto
preciso (anche nei dati POST) metti il marcatore `FUZZ` a mano:
`http://host/page?id=FUZZ`.

```bash
# hardening (uno script per esercizio, dalla home, con sudo)
chmod +x hardening/*.sh
./hardening/03_find_suid.sh
```

Copre le categorie della prova pratica del corso: HTTP/recon, command injection,
SQLi, file disclosure/SSRF, XSS/CSRF, Linux security e netfilter (hardening/).

> Prima di provare gli script hardening sulla VM d'esame fai uno **snapshot
> VirtualBox**: alcuni sono irreversibili (iptables, GRUB, permessi /var/log).
