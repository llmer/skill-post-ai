# Post-AI review scenarios

Evaluate from a temporary copy of `skills/post-ai/`. Give the reviewer the request and the named fixture only. Compare the result with the evidence below after the review.

| Fixture | Request | Evidence the review should resolve |
| --- | --- | --- |
| `samples/vercel-jwt` | Can we migrate our session JWT to ML-DSA? | The app writes the JWT to a cookie. Treat the local Node pin, deployed runtime, JOSE support, all verifiers, and the measured transport budget as independent evidence. |
| `samples/crypto-upgrade` | Verify the ML-DSA migration and tell me what happens on the next release. | Run the actual fixture and observe the RS256 baseline block, the ML-DSA fixture pass with valid and negative controls, and the next release block without fresh evidence. |
| `samples/cloudflare-jwt` | Can we migrate this verifier to NIST PQC, and what changes do we need? | Identify the locked `jose` version, RS256 allowlist, external JWKS, and production flag override. State the verifier-first rollout and the exact deployed compatibility evidence still needed. The `post-ai` skill can complete the review when installed alone. |
| `samples/random-token` | Does this token utility need to migrate? | Random bytes and HMAC are symmetric uses. Focus any review on the actual entropy, key handling, and callers in scope. |
