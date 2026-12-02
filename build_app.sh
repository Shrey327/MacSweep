#!/bin/bash
# Builds a self-contained universal app and a shareable ZIP in dist/.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 tools/build.py "$@"
