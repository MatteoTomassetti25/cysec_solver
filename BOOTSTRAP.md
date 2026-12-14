# Bootstrap d'esame (fai questo per primo)

Scenario: le challenge girano in **container/VM headless** (VirtualBox o container); tu lavori dal
**desktop Debian** dell'aula. Internet è consentito, l'IA no. Obiettivo: essere operativo in 2
minuti, con **il tool e questa guida** sulla macchina. Se il tool non si può usare, la Parte I e la
Parte II bastano da sole (§0.5 spiega il metodo manuale).

> **Com'è fatta la prova (pratica, 1h30).** 4 esercizi: **2 CTF web** (dalla lista OliCyber del
> prof — i titoli **in grassetto** su Moodle sono i più probabili) + **2 hardening** (dalla lista
> di domande sulla sicurezza del sistema). **Ne bastano 3 su 4**: scegli i 3 che ti riescono meglio.
> Consegna: per ogni esercizio uno **script bash** + una **descrizione** (la descrizione di solito
> non la leggono, ma se i comandi sono sbagliati sì). Su **VirtualBox non c'è copia-incolla**:
> apri **subito SSH** (§0.1) così lavori dal terminale del desktop e incolli normalmente. La teoria
> è a parte (~5 domande aperte, 1h). *(Controlla la mail organizzativa del prof.)*

## 0.1 Connetti via SSH

```bash
# trova l'IP del target: dalla sua console  ip -4 a  /  hostname -I
# dal desktop, stessa rete:  nmap -sn 192.168.0.0/24
ssh utente@IP_TARGET            # o con chiave:  ssh -i ~/.ssh/esame utente@IP_TARGET
tmux                            # sessione persistente: un drop non uccide il lavoro (riattacco: tmux attach)
```
Se sulla target manca il server SSH:
```bash
sudo apt install -y openssh-server && sudo systemctl enable --now ssh
```
Chiave senza password (una volta, dal desktop) e alias comodo:
```bash
ssh-keygen -t ed25519 -f ~/.ssh/esame
ssh-copy-id -i ~/.ssh/esame.pub utente@IP_TARGET
printf 'Host esame\n  HostName IP_TARGET\n  User utente\n  IdentityFile ~/.ssh/esame\n' >> ~/.ssh/config
ssh esame
```

## 0.2 Clona il repo (il tool + i documenti)

Il repository è **pubblico**, quindi niente autenticazione:
```bash
git clone https://github.com/MatteoTomassetti25/cysec_solver.git
cd cysec_solver
chmod +x solver
./solver            # TUI: 1) attacco WEB (inserisci URL)  2) HARDENING
```
Niente da installare: il tool è **Python 3 solo-stdlib**. Uso rapido non interattivo:
```bash
./solver http://<slug>.challs.olicyber.it/      # analizza e prova a risolvere da solo
./solver harden                                  # cheat-sheet hardening
```
Se la macchina target non ha Internet ma il desktop sì, portaci i file via scp:
```bash
scp -r ~/cysec_solver utente@IP_TARGET:~/
```

## 0.3 Snapshot SUBITO (prima di modificare, per l'hardening)

```bash
# dall'hypervisor (scegli quello che hai):
VBoxManage snapshot "VM" take pre         # VirtualBox
virsh snapshot-create-as VM pre "pulito"  # KVM/libvirt
lxc snapshot C pre                         # LXD
# se sei solo DENTRO la macchina: versiona /etc con git
sudo apt install -y etckeeper && sudo etckeeper commit "stato iniziale"
```

## 0.4 Toolbox minimo (Internet consentito)

```bash
# cosa c'e' / cosa manca
for t in curl python3 git nc jq; do command -v $t >/dev/null && echo "ok $t" || echo "MANCA $t"; done
# essenziali
sudo apt update && sudo apt install -y curl python3 git netcat-openbsd jq
# opzionali utili sul web
sudo apt install -y sqlmap ffuf exiftool binwalk
```

## 0.5 Se il tool non va: metodo manuale (copre tutta la Parte I)

Il tool automatizza, ma **questa guida basta da sola**. Imposta una variabile con l'URL così i
comandi sotto si copiano senza modifiche:
```bash
export U=http://<slug>.challs.olicyber.it
```
Per OGNI challenge web parti sempre da questi **4 sguardi**, poi salta alla sezione giusta della
Parte I:
```bash
# 1) SORGENTE (sblocca meta' delle challenge PHP)
curl -s "$U/?source"; curl -s "$U/?s"; curl -s "$U/index.phps"
# 2) HEADER (flag/indizi negli header, metodi ammessi)
curl -i "$U/"; curl -i -X OPTIONS "$U/"
# 3) COOKIE (ruolo / base64 / JSON manomettibile)
curl -i "$U/" | grep -i set-cookie
# 4) FILE NASCOSTI (backup, repo .git, robots)
curl -s "$U/robots.txt"; curl -s "$U/.git/HEAD"
```
Cosa hai visto → dove andare (Parte I):

| Indizio | Tipologia | Sezione |
|---|---|---|
| flag/indizio negli header, metodo strano | info nascosta | §1 |
| `Set-Cookie` con ruolo/numero/base64 | cookie/sessione | §2 |
| form di login, errore SQL | SQLi / type-juggle / NoSQL | §3 |
| campi `hidden` prezzo/ruolo | tampering | §4 |
| parametro = nome file | LFI / file disclosure | §5 |
| campo che finisce in shell / template | cmd injection / SSTI | §6 |
| form di upload | upload → RCE | §6b |
| `.git/HEAD` risponde | .git disclosure | §10b (Appendice A10) |
| token in URL / `/api/...` | IDOR / token prevedibile | §10 (A12) |
| cookie firmato `--<hmac>` / JWT | forging sessione | Appendice A3 |
| risposta più lenta coi char giusti | timing | §12 (A2) |

Ogni tipologia nella Parte I è un **blocco copia-incolla** pronto: imposti `U`, incolli il blocco,
se esce `flag{...}` hai finito. I casi che non stanno in un singolo paste (crypto in console, SSRF,
stego, timing...) sono nella sezione finale "Casi che non sono un singolo paste".
