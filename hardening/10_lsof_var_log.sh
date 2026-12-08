#!/bin/bash
# Es: trova tutti i processi con un file descriptor aperto dentro /var/log.
set -euo pipefail
# ponytail: lsof esce non-zero se non trova nulla o ha warning: '|| true' con set -e.
sudo lsof +D /var/log 2>/dev/null || true
