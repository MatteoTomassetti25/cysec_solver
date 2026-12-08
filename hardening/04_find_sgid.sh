#!/bin/bash
# Es: trova tutti gli eseguibili con bit SGID.
set -euo pipefail
sudo find / -type f -perm -2000 -print 2>/dev/null
