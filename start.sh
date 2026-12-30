#!/bin/sh
# Starts the panel on Linux and macOS. The first time it installs what it needs (about a minute).
cd "$(dirname "$0")" || exit 1
export PYTHONDONTWRITEBYTECODE=1
DATA="${ALLVISOR_DATA:-$HOME/.allvisor}"
VENV="$DATA/venv"   # outside this folder, which may be synced to a cloud drive
PY=
for p in python3.13 python3.12 python3.14 python3.11 python3; do
  if command -v $p >/dev/null && $p -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then PY=$p; break; fi
done
if [ -z "$PY" ]; then echo "Python 3.11 or later is needed: https://www.python.org/downloads/"; exit 1; fi
command -v ssh >/dev/null && command -v ssh-agent >/dev/null || { echo "The OpenSSH client is needed. On Debian or Ubuntu: apt install openssh-client"; exit 1; }
if ! cmp -s requirements.txt "$VENV/installed.txt"; then
  echo "Preparing the panel with $($PY --version)..."
  mkdir -p "$DATA" && chmod 700 "$DATA"
  $PY -m venv --clear "$VENV" || { echo "The Python environment could not be created. On Debian or Ubuntu: apt install python3-venv"; exit 1; }
  "$VENV/bin/pip" install -q --disable-pip-version-check --only-binary=:all: -r requirements.txt \
    && cp requirements.txt "$VENV/installed.txt" || { echo "It could not be installed. Check the internet connection."; exit 1; }
fi
exec "$VENV/bin/python" -m app "$@"
