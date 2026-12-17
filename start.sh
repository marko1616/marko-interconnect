#!/usr/bin/env bash
# Bootstrap only this checkout. Keep Docker elevation inside the existing manager.
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3,11))' 2>/dev/null; then
    echo 'Use Python 3.11+ on Linux. On Ubuntu 24.04: sudo apt install python3 python3-venv' >&2
    exit 1
fi
exec python3 -I scripts/bootstrap.py "$@"
