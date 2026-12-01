# Operations

1. Build your own kernel and keep its source version/hash paired with a private runtime configuration.
2. Replace the example subscription URL, controller secret and any placeholder identities privately. Preserve the required subscription UA in the HTTP provider header.
3. Seed a known-good provider cache before relying on automatic updates. Configure the subscription download route explicitly; the proxy used for downloading must not depend on the empty provider itself.
4. Native HTTP providers refresh nodes, not the main rules/groups. Update rules only through an explicit reviewed main-config change. Group name filters may need review when a publisher renames nodes.
5. Serve dashboard files through external-ui if desired. Open /ui/ on the local controller and supply that instance's controller secret. Opening the UI does not prove API authentication succeeded.
6. Check type/count, real exit identity and DNS semantics in addition to an HTTP 204. Isolate new kernels/configs on separate ports before switching.

Failed HTTP updates preserve the current usable set for the tested failures. The upstream cache writer has not been tested for abrupt power loss. Native updating does not include a separate selected-node business probe or node-set-change approval gate. Always preserve a matched last-known-good kernel/config/cache for rollback.

The optional fetch helper verifies TLS, uses the required UA, limits response size and keeps URLs off argv. It never applies provider updates. No production credentials or service-manager installation are bundled.
