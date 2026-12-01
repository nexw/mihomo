# Observed protocol subset

This documents the implemented AES-128-GCM subset, not all publisher-specific variants. Protocol constants and synthetic test vectors are part of the implementation; user/node/pass passwords and subscription material are deployment credentials and are not part of the repository.

## Pass layer

A 12-byte connection prefix appears once. SHA3-512(password) supplies the key material for HKDF-SHA3-512 with the prefix as salt and the fixed protocol context. SHAKE128(prefix || key) supplies continuous per-record masks. A record contains an authenticated 4-byte length header and an authenticated data-plus-padding body. AEAD nonces increment with little-endian carry after each operation. The prefix and first record are coalesced into the first client WebSocket message.

## Core layer

BLAKE3 derivation contexts produce the PSK and per-salt AES-GCM keys. A request begins with a 16-byte salt and 16-byte encrypted identity. The initial authenticated header contains version, TCP/UDP command, timestamp and body length; the body carries a SOCKS-style destination, padding length, padding and application bytes. Subsequent records have authenticated length/padding headers and authenticated bodies. TCP first-block sizing preserves the observed padding plan; UDP preserves datagram boundaries.

A response begins with a salt and metadata including the request salt, timestamp and lengths. The client validates type, salt echo and a 30-second response-time window. The exact derivation strings, byte order and framing are authoritative in transport/ninjacompat/corewire and passwire; public unit tests cover authentication failures and framing boundaries.

## Subscription restoration

PASS-INFO is base64 plus a fixed SHA256-based XOR container with set/replace mappings. Per-node encoded material is decoded using password-derived alphabets, XOR and raw DEFLATE, with bounded input/inflate sizes. Endpoint mapping and effective node password restoration happen before adapter parsing. There is no dependency on a proprietary binary at runtime.
