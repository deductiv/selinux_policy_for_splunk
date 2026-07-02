#!/usr/bin/env bash
# install.sh — Thin bash shim for the Splunk SELinux policy installer.
#
# Locates Splunk's bundled Python runtime and delegates all logic to
# install.py.  Accepts and forwards all arguments unchanged.
#
# Usage:
#   ./install.sh [--splunk-home PATH] [--dry-run] [--preview] [--verbose]
#                [--permissive] [--configure-rbac GROUP]
#                [--add-fcontext PATH] [-h|--help]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── choose Python for metadata/preflight modes ──────────────────────────────

_metadata_mode=0
for _arg in "$@"; do
    case "$_arg" in
        --dry-run|--help|-h)
            _metadata_mode=1
            break
            ;;
    esac
done

if [[ "$_metadata_mode" -eq 1 ]]; then
    for _py in python3 python; do
        if command -v "$_py" &>/dev/null; then
            exec "$_py" "$SCRIPT_DIR/install.py" "$@"
        fi
    done
    echo "ERROR: No Python interpreter found. Checked: python3, python" >&2
    exit 1
fi

# ── locate SPLUNK_HOME ──────────────────────────────────────────────────────
# Priority: --splunk-home argument → SPLUNK_HOME env → common candidate paths.

_splunk_home=""

# Quick pre-scan of argv for --splunk-home before Python is available.
_args=("$@")
for (( i=0; i<${#_args[@]}; i++ )); do
    if [[ "${_args[$i]}" == "--splunk-home" ]] && (( i+1 < ${#_args[@]} )); then
        _splunk_home="${_args[$((i+1))]}"
        break
    elif [[ "${_args[$i]}" == --splunk-home=* ]]; then
        _splunk_home="${_args[$i]#*=}"
        break
    fi
done

if [[ -z "$_splunk_home" && -n "${SPLUNK_HOME:-}" ]]; then
    _splunk_home="$SPLUNK_HOME"
fi

if [[ -z "$_splunk_home" ]]; then
    for _candidate in /opt/splunk /opt/splunkforwarder; do
        if [[ -f "$_candidate/bin/splunk" ]]; then
            _splunk_home="$_candidate"
            break
        fi
    done
fi

if [[ -z "$_splunk_home" ]]; then
    echo "ERROR: Could not locate a Splunk installation." >&2
    echo "       Use --splunk-home PATH or set the SPLUNK_HOME environment variable." >&2
    exit 1
fi

if [[ ! -d "$_splunk_home" ]]; then
    echo "ERROR: Splunk home directory does not exist: $_splunk_home" >&2
    exit 1
fi

# ── locate Splunk's bundled Python ─────────────────────────────────────────

_splunk_python=""
for _py in python3.9 python3.7 python3 python; do
    _candidate="$_splunk_home/bin/$_py"
    if [[ -x "$_candidate" ]]; then
        _splunk_python="$_candidate"
        break
    fi
done

if [[ -z "$_splunk_python" ]]; then
    echo "ERROR: No Python interpreter found under $_splunk_home/bin/." >&2
    echo "       Checked: python3.9, python3.7, python3, python" >&2
    exit 1
fi

# ── delegate to install.py ──────────────────────────────────────────────────
exec "$_splunk_python" "$SCRIPT_DIR/install.py" "$@"
