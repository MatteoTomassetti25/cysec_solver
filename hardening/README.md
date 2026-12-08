# Hardening — Script di soluzione (Debian 13)

Uno script bash per esercizio, come richiede la consegna d'esame.
Si assume: eseguiti dalla **home** dell'utente fornito, con `sudo NOPASSWD`.

> Prima di provarli, fai uno **snapshot VirtualBox** (o copia il disco): alcuni
> script sono distruttivi/irreversibili (iptables, GRUB, permessi /var/log).

| # | Script | Esercizio |
|---|--------|-----------|
| 01 | `01_sudoers_single_command.sh [utente] [/path/cmd]` | sudo: un solo comando (nmap) |
| 02 | `02_sudoers_command_no_param.sh [utente] [/path/cmd]` | sudo: nmap senza parametri |
| 03 | `03_find_suid.sh` | trova eseguibili SUID |
| 04 | `04_find_sgid.sh` | trova eseguibili SGID |
| 05 | `05_systemd_netcat_shell.sh [porta]` | unit systemd: bind shell netcat |
| 06 | `06_pam_password_quality.sh` | PAM: password >=8, Aa + simboli |
| 07 | `07_grub_password.sh [utente] [pass]` | password GRUB (blocca edit kernel) |
| 08 | `08_var_log_root_only.sh` | /var/log leggibile solo da root |
| 09 | `09_sudoers_cat_logs.sh [utente]` | sudo: solo `cat` dei log |
| 10 | `10_lsof_var_log.sh` | processi con FD aperto in /var/log |
| 11 | `11_docker_privesc.sh [immagine]` | privesc tramite gruppo docker |
| 12 | `12_find_world_writable_file_in_home.sh [base]` | file world-writable in home |
| 13 | `13_find_world_writable_dir_in_home.sh [base]` | cartelle world-writable in home |
| 14 | `14_user_password_expires_daily.sh [utente]` | utente con password che scade ogni giorno |
| 15 | `15_iptables_ssh_only.sh` | iptables: solo SSH (22) |
| 16 | `16_iptables_ssh_from_ip_plus_web.sh [ip]` | SSH da 1.2.3.4 + web da tutti |
| 17 | `17_iptables_block_internet_keep_web.sh` | blocca navigazione, web attivo |
| 18 | `18_iptables_ssh_and_web.sh` | iptables: SSH + web (22,80,443) |

## Uso

```bash
chmod +x hardening/*.sh
./hardening/03_find_suid.sh
./hardening/16_iptables_ssh_from_ip_plus_web.sh 1.2.3.4
```

Gli `# ponytail:` nei file segnalano scorciatoie volute e il loro limite noto.
