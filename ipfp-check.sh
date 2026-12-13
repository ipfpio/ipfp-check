#!/usr/bin/env bash
# ipfp-check.sh: Zero-dependency CLI wrapper for https://ipfp.io
set -euo pipefail

if [ "${1:-}" = "-f" ] && [ -n "${2:-}" ]; then
  if command -v python3 >/dev/null 2>&1; then
    exec python3 "$(dirname "$0")/ipfp_check.py" "$2"
  else
    echo "python3 is required for batch file scanning (-f)." >&2
    exit 1
  fi
fi

if [ -n "${1:-}" ]; then
  exec curl -fsS "https://ipfp.io/$1"
else
  exec curl -fsS "https://ipfp.io/"
fi
