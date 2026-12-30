# Mihomo Ninja compatibility fork

A source-buildable Mihomo fork with a Ninja inbound, a Ninja outbound and document-scoped subscription normalization. Based on upstream v1.19.32 (`88dcbf7f1614a67c3b36b848ee3592dfa92ada36`); this is an independent compatibility implementation, not an official service-provider release.

## Build

Go 1.25 or newer is required. The current implementation was built with Go 1.27.1 for Android ARM64 and cross-compiled for macOS ARM64.

```sh
sh scripts/build-ninja.sh
# Native compilation output: .build/mihomo-ninja
```

For another target, set GOOS/GOARCH and CGO_ENABLED=0 before running the script. `with_gvisor` is enabled. macOS signing and actual platform integration must be performed and verified on a Mac.

## Self-hosted listener

Run `sh scripts/build-ninja-server.sh` for a Linux amd64 v1 archive containing the binary, local config templates, process manager and offline TCP/UDP test. See the [listener guide](docs/ninja-server.md) and [Chinese quick start](scripts/ninja-server/README.zh-CN.md).

## Tests

```sh
go test ./adapter ./adapter/outbound ./adapter/provider ./config ./common/ninjaconfig ./transport/ninjacompat/...
```

These tests use public synthetic identities and include framing, authentication, config/provider parsing, and clearing handshake deadlines. They do not require a private subscription. See [validation and limitations](docs/ninja-validation.md) for the boundary between public regression tests and previously observed integration results.

## Configuration

[examples/ninja-config.yaml](examples/ninja-config.yaml) shows native HTTP providers with the required UA, an explicit download route, cached nodes, fail-closed proxy groups, and split DNS. All credentials/endpoints in the examples are placeholders; the examples do not provide usable proxy access.

The native provider updates nodes only. Rules and groups stay in the main config until explicitly changed. A provider document must contain its own `#!PASS-INFO` header, or fully decoded nodes must explicitly set `ninja-plain: true`. Normalization has no cross-document global state. Supported transport: AES-128-GCM over TLS/WebSocket/pass, TCP and observed fixed-target Ninja UDP command 2. Unsupported transport variants are rejected.

Keep live configs, subscription URLs, decoded endpoints, provider caches and dashboard keys in private runtime directories, outside tracked files. `scripts/fetch-subscription.py` is an optional standalone HTTPS downloader with hidden URL input; it is not required by native HTTP providers.

More: [architecture](docs/ninja-architecture.md), [protocol notes](docs/ninja-protocol.md), [operations](docs/ninja-operations.md), [remaining work](docs/ninja-roadmap.md).

## Provenance and license

The upstream source, copyright notices and [GPL-3.0 license](LICENSE) are retained. See [UPSTREAM.md](UPSTREAM.md). No original proprietary executables, disassembly dumps, captured traffic, real subscription snapshots or deployed rule snapshots are included. Third-party dependencies are declared in go.mod/go.sum and retain their own licenses.
