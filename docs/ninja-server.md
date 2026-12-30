# Ninja listener and offline acceptance test

The server runs inside Mihomo. A `type: ninja` listener accepts one configured identity over TLS 1.2+ and HTTP/1.1 WebSocket. The transport validates the pass and core request before submitting a TCP stream or a UDP datagram to the normal Mihomo tunnel. Rules can match `IN-TYPE,NINJA` or the listener name. Each WebSocket owns one destination. TCP supports host names and IP literals. UDP command 2 requires a fixed IP and port, and replies from other endpoints are discarded.

## Build and verify on Linux x86_64

From the source root with Go 1.25+, GNU tar and sha256sum, run

```sh
sh scripts/build-ninja-server.sh
cd .build
sha256sum -c mihomo-ninja-server-linux-amd64-v1.tar.gz.sha256
tar -xzf mihomo-ninja-server-linux-amd64-v1.tar.gz
cd mihomo-ninja-server-linux-amd64-v1
sha256sum -c SHA256SUMS
./test.sh
```

The build sets `GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0`, with `with_gvisor,with_large_udp`. Set `BUILD_TIME` to an ISO UTC timestamp for a fixed build stamp. The opt-in UDP buffer is 64 KiB for all UDP socket reads in this build. The standard build retains 16 KiB and `with_low_memory` takes precedence with 8 KiB. The Ninja transport caps each datagram at 60,000 bytes. Both ends and the intervening network must accommodate the chosen datagram size.

The test uses Python 3.8+ and OpenSSL with `req -addext`. It creates private temporary homes, a new local certificate and three independent random secrets. The client verifies the server certificate. Two separate Mihomo processes proxy loopback traffic to independent TCP, HTTP and UDP destinations. The test compares complete replies with a digest and the reversed request and checks the origins' receive history and the server log. There is no external service or subscription dependency. To test a previous client, run `python3 test-ninja-server.py --client-binary /path/to/older-client --skip-greeting` without `--large-udp`.

## Configuration

Run `./manage.sh init` once to render [server](../scripts/ninja-server/server.yaml.in) and [client](../scripts/ninja-server/client.yaml.in) templates into `demo/server` and `demo/client`. The local test certificate is valid for seven days. `./manage.sh run server` and `./manage.sh run client` run the two processes in the foreground in separate terminals. The [Chinese package guide](../scripts/ninja-server/README.zh-CN.md) includes background management, log locations and a manual HTTP check.

| Listener setting | Client setting | Behavior |
| --- | --- | --- |
| `listen` and `port` | `server` and `port` | One TCP port. Omitted listen address defaults to 127.0.0.1. |
| `certificate` and `private-key` | `servername`, `tls: true` | Provide a matching pair under the server home. Keep `skip-cert-verify: false`. |
| `ws-path` | `ws-opts.path` | Exact request URI. Defaults to `/`. |
| `password`, `node-password` | Same names | Required per listener. |
| `pass-password` | `pass-opts.password` | Required. The client uses `pass: true` and AES-128-GCM for both layers. |
| `udp` | `udp` | Disabled by default on the listener. UDP travels on the TLS connection. |
| `max-connections` | — | Defaults to 512 accepted sockets, including pending handshakes. |

The explicit client identity uses `ninja-plain: true`. A client has no need for the server private key. For remote use, replace the localhost certificate with a trusted certificate, set matching names and a reachable endpoint, restrict ingress to intended clients, and replace the loopback-only demo permission with rules for authorized destinations. Retain a final reject rule. Keep generated files, credentials and logs outside source control.

The listener applies a 15-second Ninja handshake deadline and a two-minute idle read timeout for UDP. Synchronize client and server clocks within 30 seconds. Each listener tracks up to 65,536 recent request salts in memory while their authenticated timestamps are valid. A new listener or a restarted process starts with an empty cache. No state is shared between machines.

## Local regression tests

```sh
go test -tags with_gvisor,with_large_udp ./transport/ninjacompat/... ./component/loopback ./common/ninjaconfig ./adapter ./adapter/outbound ./adapter/provider ./config
go test -tags with_gvisor,with_large_udp ./listener/inbound -run Ninja
```

The tests cover invalid credentials, wrong paths, UDP disabled, replay handling, frame validation, multi-record data, UDP boundaries, source filtering, connection shutdown and port reuse. The local checks do not measure remote network performance.
