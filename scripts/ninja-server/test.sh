#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec python3 ./test-ninja-server.py --binary ./mihomo-ninja --large-udp "$@"
