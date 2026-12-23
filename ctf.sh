#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$PWD/tools/bin:$PATH"
if [ -x .venv/bin/python ]; then
  PY=.venv/bin/python
elif [ -x .venv/Scripts/python.exe ]; then
  PY=.venv/Scripts/python.exe
else
  echo "venv missing: run scripts/bootstrap.sh first" >&2
  exit 1
fi
exec "$PY" -m farm "$@"
