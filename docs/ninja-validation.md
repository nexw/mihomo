# Validation record and limits

Public regression tests are checked in. Private node addresses, provider files and raw captured evidence are intentionally excluded. The integration observations below are summarized results from an authorized local environment; they are not automatically reproducible without an appropriate subscription.

- Main and file/HTTP provider paths registered 33 observed Ninja nodes. Both main and selected alternate outbounds completed HTTPS; this does not certify every node or AI service account.
- Native HTTP provider: updates, malformed payload/503/read-timeout retention, cache startup while source unavailable, and later recovery passed controlled local tests. Raw PASS-INFO documents were also accepted over HTTP.
- Old reference and rebuilt kernels each passed local 1/8/32 concurrency (32 requests per setting), a 100 MiB upload SHA256 check, and a 30-minute held request followed by an exact response. A local synthetic endpoint is not a WAN SLA or sustained-stream benchmark.
- Additional repeated local transfers passed. Higher late-idle RSS in the rebuild exceeded the initial relative budget; approximately 7.5 MiB of absolute difference was mainly file-backed mapping. Anonymous memory was not higher in the sampled snapshot. Matched upstream/compiler/build comparisons remain necessary; no universal no-regression claim is made.
- DNS checks included A/CNAME records, NXDOMAIN, a DNSSEC failure sample, and fail-closed behavior after blocking the proxy DNS route. Latency improved for some samples and increased for others; answer correctness is a prerequisite for comparing speed.
- Android ARM64 ran locally. macOS ARM64 cross-compilation succeeded, but signing, runtime and platform integration remain unverified. TUN/IPv6, real network switching, full CDN/local-domain behavior and multi-period real-node performance remain open.
