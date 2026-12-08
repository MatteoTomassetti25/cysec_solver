#!/bin/bash
# Es: trova tutti i processi con un file descriptor aperto dentro /var/log.
set -euo pipefail
sudo lsof +D /var/log 2>/dev/null
