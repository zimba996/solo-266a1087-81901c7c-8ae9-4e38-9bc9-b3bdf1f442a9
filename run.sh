#!/usr/bin/env bash
# Local (non-Docker) entrypoint.  Usage: ./run.sh [extra args are ignored]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
export PYTHONUNBUFFERED=1
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"
export DATA_DIR="${DATA_DIR:-$SCRIPT_DIR/.data}"
export PORTS="${PORTS:-8080,8000}"
exec python3 -m app "$@"
