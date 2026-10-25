#!/usr/bin/env sh
# Monitoring Domain (macOS/Linux): ./run.sh  [--reinstall | --sqlite | --setup-only | --no-browser]
cd "$(dirname "$0")" || exit 1
for p in python3 python; do
    if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
        exec "$p" scripts/bootstrap.py "$@"
    fi
done
echo "Python 3.9+ tidak ditemukan. Pasang dari https://www.python.org/downloads/ lalu jalankan ./run.sh lagi."
exit 1
