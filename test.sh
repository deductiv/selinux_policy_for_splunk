#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Prefer Splunk's bundled Python if available; fall back to system python3.
PYTHON=""
for _py in /opt/splunk/bin/python3.9 /opt/splunk/bin/python3.7 \
           /opt/splunk/bin/python3 python3 python; do
    if command -v "$_py" &>/dev/null; then
        PYTHON="$_py"
        break
    fi
done

if [[ -z "$PYTHON" ]]; then
    echo "ERROR: No Python interpreter found." >&2
    exit 1
fi

cd "$SCRIPT_DIR"
exec "$PYTHON" -m unittest discover -s tests/ -t . -v
