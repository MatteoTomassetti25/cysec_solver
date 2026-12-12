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

**`auto`** (basta l'URL) è l'ingresso consigliato e lavora **per tipologia**, non
per singola challenge. Tre fasi:

1. **Discovery (`crawl`)** — visita le risorse same-origin (link, `src`,
   `action`, `robots.txt` e i suoi path, destinazioni dei 3xx) **senza seguire i
   redirect** (così pesca la flag mostrata *prima* di un 302) e scansiona ogni
   corpo **e header** per flag intere e **frammenti** (flag spezzata in
   HTML/JS/CSS).
2. **Inventario** — censisce **tutti gli input controllabili** trovati: cookie
   (dal server e quelli impostati dal JS), parametri di query, campi dei form
   (anche `hidden`), e i segreti/chiavi/cifrati dentro il JS.
3. **Attacchi per tecnica** — ogni tecnica agisce in modo **uniforme su tutto
   l'inventario**: *access control* (eleva ogni cookie/campo/parametro:
   `false->true`, numero->max/`0`/negativo, `->admin`, anche in base64), *cookie
   base64/JSON* (decodifica il cookie, mette `is_admin->1`, `price->1`,
   `saldo->max`, riencoda e rimanda: es. carrello dei meme-shop, sessioni admin),
   *cookie identità* (se il cookie contiene il tuo username lo sostituisce con
   `admin`: es. CMA), *SQLi* (bypass sui login + payload sui parametri),
   *API JSON* (root che elenca `register`/`login`/`admin`: registra+logga via JSON
   e, se il `session_id` è un intero piccolo, lo **brute-forza** — IDOR, es.
   too-small-reminder), *JWT* (`alg=none`), *LFI/command injection* sui parametri,
   e come ultima risorsa *timing attack* (vedi sotto). Si ferma alla prima flag.

Quando l'auto non chiude (crypto lato client, logica multi-step) compare un
**menu di alternative** numerato, costruito solo su ciò che è stato trovato.
Scrivi il **numero** di un'alternativa e si apre il suo **passo‑per‑passo
numerato**, diviso in due: **`Da terminale`** (comandi `curl`/`./cysec` già
pronti) e **`Da Chrome (F12)`** (dove cliccare negli Strumenti per
sviluppatori: Application→Cookies, Network→Edit and Resend, Console per
`AES_decrypt(...)`, Sources, Elements…). Gli attacchi restano sempre
**same-origin** (mai verso CDN/host esterni).

Sui **form/login** l'engine è robusto: legge gli attributi HTML anche **senza
apici**, rispetta il **metodo** (`GET`→query, `POST`→body, default GET), **invia
il bottone di submit** (`<button name=login>` → serve a chi fa
`isset($_POST['login'])`), inietta i payload SQLi in **ogni campo** (password e
campo singolo compresi) e **mantiene i campi hidden/CSRF** al loro valore. Fa
anche, in automatico, il flusso **registrazione → login** (gestisce l'**auto-login
al register**) e, appena entra, **ri-crawla l'area riservata** e la attacca: invia
i form (popola es. il carrello) e **manomette i cookie base64/JSON** (prezzo→1) con
checkout → legge `buy_list`/ordini. Così risolve da solo anche gli **shop con
login** (es. _MEME SHOP_). Fa pure il **tampering dei campi hidden** (prezzo/id →
`0`/negativo/`admin`). Usa **credenziali di sole lettere** (molti validator
scartano le cifre con "Caratteri invalidi") e, se un form ha **più bottoni submit**
(login+register insieme), invia solo quello giusto. Gli upload e i login basati su
bot/sessione firmata non sono automatizzabili: finiscono in guida con cosa provare.

**Timing attack** (`./cysec timing <url> [lunghezza]`, e provato in automatico come
ultima risorsa sui form con un solo campo testo): estrae un segreto char-per-char
sfruttando il ritardo del server sui caratteri giusti (confronto char-by-char con
`usleep`). Richieste **concorrenti** per posizione e **minimo di più campioni** per
battere il jitter di rete; rileva da solo la lunghezza. Es. _time-is-key_.

**La flag si ottiene sempre**, anche quando non è pulita:
- se è **dietro un login**, l'engine entra (bypass SQLi o registra→login) e poi
  raccoglie e scansiona le pagine riservate (profilo, `flag.php`, ecc.);
- se **non è in formato `flag{...}`**, una rete di sicurezza cerca altri wrapper
  (`CTF{...}`, `OLI{...}`…), i pattern `flag: xxx` e le flag dentro **base64**,
  su **tutte** le risposte viste nella sessione;
- se ancora non emerge, dal menu `r` **mostra il testo** (senza tag) delle
  pagine viste più ricche, così la flag si legge a occhio comunque.
In interattivo: `a` riprova gli attacchi, `s` salva **`solve.sh`**, `t` mostra i
**comandi `curl` equivalenti**. All'esame Internet è consentito e il tool è tuo
(usabile); vietata solo l'AI/chatbot.

Check delle funzioni pure (senza rete): `python3 test_cysec.py`.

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
