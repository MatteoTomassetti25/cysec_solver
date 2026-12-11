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

**`auto`** (basta l'URL) è l'ingresso consigliato: fa la ricognizione (header,
cookie, form, commenti, e **scarica i file `.js`** cercando segreti/flag/chiavi),
poi elenca gli **scenari** ordinati dal più probabile, ognuno con i **passi
concreti** da seguire a mano (comandi `curl`/`./cysec` già pronti): flag in
chiaro, **flag spezzata** in HTML/JS/CSS, logica lato client (JS/AES, con
chiave+cifrato+comando pronto), cookie forgiabile, **cookie deciso dal client
(JS)**, JWT, login SQLi/brute, injection sui parametri, XSS, **link/endpoint
interni**, redirect, `robots.txt`, spider. Gli scenari segnati `[auto]` li
**prova da solo** (robots+path, forgia i cookie `false->true`/`user->admin`
anche in base64, JWT `alg=none`, **bypass SQLi sul login**, segue i
**link/endpoint senza redirect** per pescare la flag prima del 302, **scrive i
cookie impostati dal JS** con valori vincenti, segue i redirect, inietta nei
parametri) e **riporta le flag trovate**. In interattivo scegli un numero per
tentare quello scenario, `a` per provarli tutti, `s` per salvare `solve.sh`.

Dal menu puoi salvare **`solve.sh`**: lo script bash con tutti i comandi fatti,
pronto da consegnare (all'esame Internet è consentito e il tool è tuo, quindi
usabile; vietata solo l'AI/chatbot). Ogni tool mostra anche i **comandi `curl`
equivalenti** a ogni richiesta, per rifare l'esercizio a mano.

**`harden`** — cheat-sheet dei comandi Linux di hardening (permessi/SUID, utenti,
SSH, netfilter, servizi, sysctl, log) per i 2 esercizi di sistema; `./cysec harden ssh`
filtra per argomento.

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
