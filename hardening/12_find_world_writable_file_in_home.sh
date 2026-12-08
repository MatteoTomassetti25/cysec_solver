#!/bin/bash
# Es: cerca file nella home di un utente scrivibili da tutti (world-writable).
set -euo pipefail
BASE="${1:-/home}"
sudo find "$BASE" -xdev -type f -perm -0002 -print 2>/dev/null || true
