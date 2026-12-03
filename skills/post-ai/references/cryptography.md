# Migration recipes

Identify what each path protects, who owns it, which peers depend on it, and how long confidentiality or signature verification must last. Trace protocol use before assigning a candidate to a path. A randomly generated opaque token and an HMAC are symmetric uses. Assess strength, storage, and rotation for that use. The [NIST transition guidance](https://csrc.nist.gov/pubs/ir/8547/final) and [crypto agility guidance](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) cover prioritization and future algorithm changes.

## Hybrid TLS key agreement

- Identify each connection and its termination point. Separate the public edge, edge-to-origin, and service-to-service connections. Determine which team or provider owns each configuration.
- Look up supported groups at the actual client and server versions. For a Cloudflare-fronted service, cross-check the [product support matrix](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/) and [origin configuration](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/). Check effective configuration before recommending a change. Stage the smallest supported change and check handshake failures before enforcing a required group.
- Run one certificate-verified TLS 1.3 handshake against an explicitly approved policy endpoint. Observed key agreement covers that direct negotiation. Certificate authentication, other client capabilities, proxy-to-origin negotiation, and other network paths need their own evidence. When provider telemetry is available, use the actual connection data for that hop.

## JWT and other signature migrations

- Trace the issuer, all consumers, and the effective public key source. Confirm the exact JOSE version, signature allowlist, key format, runtime, and token transport. [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html#section-5) defines the ML-DSA JWS variants. Its ML-DSA-65 signature uses 4,412 base64url characters before header and claims. Measure the full cookie or header against the narrowest applicable limit.
- For Cloudflare Workers, check the selected environment's effective flags and version against the [Web Crypto compatibility flag documentation](https://developers.cloudflare.com/workers/configuration/compatibility-flags/#web-crypto-modern-algorithms). Add a required flag alongside the environment's existing settings if supported. For Node on Vercel, verify the function's actual runtime separately from local `.nvmrc` and build setup. [Vercel runtime documentation](https://vercel.com/docs/functions/runtimes/node-js/node-js-versions)
- Roll out consumers, key distribution, and pinned algorithm and key policy first. Add the new key under a distinct ID. Switch issuance after the new path verifies, then retire legacy acceptance after the agreed transition period. For long-lived signed artifacts, plan historical verification and distribution of trusted keys.
- Exercise the real verifier with synthetic signed and modified data. Confirm intended rejection and applicable legacy overlap, such as validated previously issued tokens. Capture full transport size. Keep issuer, audience, and expiry checks in the app's real verifier.

## Encryption and key wrapping

Use ML-KEM for key establishment in an interoperable, supported protocol. Find whether the application can read historical ciphertext across key or format versions and arrange a gradual migration, rewrapping, or re-encryption as appropriate. Check KMS or provider support for the specific operation and parameters. Before enforcement, verify that distinct supported versions behave as intended and unauthorized or modified data fails using synthetic keys and data.
