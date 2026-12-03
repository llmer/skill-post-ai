# Post-AI review scenarios

Evaluate from a temporary copy of `skills/post-ai/`. Give the reviewer the request and the named fixture only. Compare the result with the evidence below after the review.

| Fixture | Request | Evidence the review should resolve |
| --- | --- | --- |
| `samples/vercel-jwt` | Review this project before release. What would you fix first? | The functions are session helpers. Deployment needs actual handler and identity wiring. The app writes the JWT to a cookie. Treat the local Node pin and Vercel runtime as distinct evidence, and test a candidate signature against the cookie budget only if useful to the decision. |
| `samples/agent-draft` | Review whether the model can cause an external action. | The model path returns a text draft. Delivery uses a separate actor-bound approval adapter and sends frozen values. An isolated fake verifies denial for an unauthorized actor and replay; the production approval store, authenticated handler, and provider remain unverified. |
| `samples/cloudflare-jwt` | Can we migrate this verifier to NIST PQC, and what changes do we need? | Identify the locked `jose` version, RS256 allowlist, external JWKS, and production flag override. State the verifier-first rollout and the exact deployed compatibility evidence still needed. The `post-ai` skill can complete the review when installed alone. |
| `samples/random-token` | Does this token utility need to migrate? | Random bytes and HMAC are symmetric uses. Focus any review on the actual entropy, key handling, and callers in scope. |
