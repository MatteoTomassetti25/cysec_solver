# cysec_solver

Risolutore da terminale per la prova pratica di cybersecurity (web + hardening).
Zero installazione: `cysec` usa **solo** la libreria standard di Python 3.

## Contenuto

- **`cysec`** — tool di web security (auto, sqli, xss, cmdi, lfi, ssrf, csrf,
  brute, redir, spider, req, jwt, cookie/JWT, race, decode, scan, recon). Un
  file, stdlib pura, nessuna dipendenza. Pensato per le challenge web consigliate
  su OliCyber (Rick Roller, Flags shop, Admin's secret, Cookie Monster, ...).
- **`hardening/`** — 18 script bash per gli esercizi di hardening su Debian 13
  (sudoers, SUID/SGID, systemd, PAM, GRUB, iptables, docker privesc, ...).

## Uso rapido

```bash
chmod +x cysec                 # serve solo python3 (gia' su Debian 13)
./cysec                        # menu interattivo
./cysec http://host/           # analisi automatica: dai l'URL, ti da' tutto
./cysec sqli 'http://host/page?id=1'   # singolo tool
```

Tool web mirati alle challenge consigliate:

- **`redir`** — catena di redirect, ogni hop con status, `Location` e `Set-Cookie` (Rick Roller).
- **`spider`** — segue i link same-origin e raccoglie commenti, campi nascosti e flag (Sito Vuoto, Curious George).
- **`req`** — rimanda una richiesta con metodo, header, cookie e body a scelta: manipolazione di prezzo/ruolo (Flags shop, virtualBank, NFT gallery).
- **`jwt`** — decodifica un JWT e lo riforgia: `alg=none` o HS256 con chiave debole (Admin's secret).

**`auto`** (basta l'URL): header di sicurezza presenti/mancanti, cookie con i
loro flag (Secure, HttpOnly, SameSite) e warning su quelli mancanti, decodifica
JWT/base64 del valore, sessione, form con metodo/campi e rilevazione token
anti-CSRF, commenti e campi nascosti, path interessanti, flag nel body.

Ogni tool, alla fine, stampa la sezione **«Comandi equivalenti»**: il comando
`curl` corrispondente a ogni richiesta fatta, con un commento che spiega il tipo
di richiesta. Servono a rifare l'esercizio a mano, passo per passo (utile per
l'esame, dove l'AI non si puo' usare).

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
