#!/usr/bin/env bash
# One-command local acceptance run (spawns its own server on an ephemeral port).
# For a Docker Compose stack use:
#   docker compose up -d
#   python3 tests/selftest.py --base-url http://127.0.0.1:8080
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
exec python3 tests/selftest.py "$@"
