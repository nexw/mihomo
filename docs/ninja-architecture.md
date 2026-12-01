# Architecture

The original Mihomo inbound, routing, DNS, provider and group machinery is retained. The Ninja outbound delegates network dialing to Mihomo, preserving dialer settings, then composes TLS → WebSocket → pass framing → Ninja core framing.

Main configuration and provider documents use the same document-scoped restoration entry point. Each encoded provider is self-contained: PASS-INFO supplies transport settings; per-node obfuscation restores endpoints and effective node identities. Fully decoded public fixtures use ninja-plain explicitly. Invalid normalization or unsupported variants return errors rather than being reinterpreted as another proxy type.

Proxy groups must explicitly configure empty-fallback: REJECT where failure must not permit DIRECT. This does not turn every other routing rule or application into a proxy-only policy. Native HTTP provider downloads must have a bootstrap route that does not depend on loading the very same provider. Static UI assets may be installed locally and served with external-ui; API clients must use the matching controller secret.

Long-lived connections clear the temporary TLS/WebSocket handshake deadline before returning to Mihomo. UDP associations are fixed-target: writes to another target are explicitly rejected. This UDP framing is not the standard UOT v2 protocol.
