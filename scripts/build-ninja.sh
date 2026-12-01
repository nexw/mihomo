#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p .build
export GOTOOLCHAIN=local
go build -mod=readonly -tags with_gvisor \
  -ldflags '-X github.com/metacubex/mihomo/constant.Version=ninja-rebuild-v1.19.32' \
  -o .build/mihomo-ninja .
