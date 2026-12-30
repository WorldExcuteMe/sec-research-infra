#!/usr/bin/env bash
# Run a script file inside WSL with CRLF stripped and proxy env passthrough.
# Usage (from PowerShell):
#   wsl.exe bash /mnt/c/<repo>/verify/tools/wsl-exec.sh /mnt/c/<repo>/<script>.sh [args...]
# The script file itself must use LF line endings; this helper strips any stray CR.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: wsl-exec.sh <script.sh> [args...]" >&2
  exit 2
fi

SCRIPT="$1"
shift

for var in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy; do
  if [ -n "${!var:-}" ]; then
    export "$var"
  fi
done

sed -i 's/\r$//' "$SCRIPT"
exec bash "$SCRIPT" "$@"
