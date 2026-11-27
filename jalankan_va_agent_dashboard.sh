#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export VA_PORT="${1:-${VA_PORT:-8899}}"
echo "  Dashboard Lokal : http://127.0.0.1:${VA_PORT}"
IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
if [[ -n "${IP}" ]]; then
  echo "  Akses WiFi/LAN  : http://${IP}:${VA_PORT}"
fi
echo "  Folder Output   : $(pwd)/VA_Reports_Output/"
exec python3 va_guardian/app.py
