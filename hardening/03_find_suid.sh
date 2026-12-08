#!/bin/bash
# Es: trova tutti gli eseguibili con bit SUID.
set -euo pipefail
sudo find / -type f -perm -4000 -print 2>/dev/null
