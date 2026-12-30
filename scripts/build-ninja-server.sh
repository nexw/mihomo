#!/bin/sh
# Build and archive only the files on the explicit allowlist below.
set -eu
umask 022
cd "$(dirname "$0")/.."
name=mihomo-ninja-server-linux-amd64-v1
out=${1:-.build}
mkdir -p "$out"
out=$(cd "$out" && pwd -P)
work=$(mktemp -d "$out/.ninja.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/$name"
dst=$work/$name
version=ninja-rebuild-v1.19.32-inbound.1
stamp=${BUILD_TIME:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
export GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
go build -mod=readonly -tags with_gvisor,with_large_udp -trimpath -buildvcs=false \
    -ldflags "-X github.com/metacubex/mihomo/constant.Version=$version -X github.com/metacubex/mihomo/constant.BuildTime=$stamp -w -s -buildid=" \
    -o "$dst/mihomo-ninja" .
for file in manage.sh test.sh test-ninja-server.py server.yaml.in client.yaml.in README.zh-CN.md; do
    cp "scripts/ninja-server/$file" "$dst/"
done
cp LICENSE "$dst/"
(
    cd "$dst"
    chmod 755 mihomo-ninja manage.sh test.sh test-ninja-server.py
    chmod 644 LICENSE README.zh-CN.md server.yaml.in client.yaml.in
    sha256sum LICENSE README.zh-CN.md client.yaml.in manage.sh mihomo-ninja server.yaml.in test-ninja-server.py test.sh >SHA256SUMS
)
(
    cd "$work"
    tar --sort=name --owner=0 --group=0 --numeric-owner -czf "$name.tar.gz" "$name"
    sha256sum "$name.tar.gz" >"$name.tar.gz.sha256"
    mv "$name.tar.gz" "$name.tar.gz.sha256" "$out/"
)
echo "$out/$name.tar.gz"
