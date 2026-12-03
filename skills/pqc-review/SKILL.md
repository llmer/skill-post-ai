---
name: pqc-review
description: Read-only post-quantum cryptography readiness review of a local codebase. Finds RSA, ECDSA, ECDH, and JWT usage, resolves whether the exact stack (Node, jose, Vercel, Cloudflare Workers, OpenSSL) supports ML-DSA and ML-KEM, runs safe local probes, and returns a compatibility decision with a rollout plan. Use when the user asks "are we quantum-safe", "is this PQC ready", "can we migrate our JWT to ML-DSA", "does our TLS support X25519MLKEM768", or wants a NIST PQC (FIPS 203/204/205) readiness check for app signing, public-key encryption, key generation, or TLS. For a tracked migration with a policy file, release evidence, and a CI gate, use post-ai. Not for general crypto bug hunting such as nonce reuse, password hashing, or weak cipher modes.
license: MIT
metadata:
  author: LLMer
  version: "0.2.0"
---

# Post-quantum readiness review

Give a compatibility decision and a prioritized remediation plan for the paths the project actually uses. Resolve support questions yourself with source, official references, and safe probes, so the user gets an answer for their stack and not a list of things to look up.

## Authorization

The review is read-only. Make changes only when the user separately asks for them.

- `review.py` reads the project offline and reports locations without quoting source or key material.
- `probe.mjs` uses throwaway keys. With `--jose-project` it imports the `jose` package installed in that project, so run that mode on a dependency tree the user trusts.
- A TLS check opens one connection to a host. Run it against endpoints the user supplied or approved.
- Probes use runtimes already on `PATH` or in the project's own dependency tree, and write only outside the project. Installing dependencies, running `wrangler dev` (which writes `.wrangler/`), or borrowing a runtime from an unrelated project needs the user's go-ahead. Name the runtime and where it came from in the report.
- The review covers the directory the user named. When a signer, verifier, or key source lives elsewhere, record it as unknown and ask.

Leave private keys, real tokens, and customer data out of probes and reports.

## Commands

```sh
python3 <skill-dir>/scripts/review.py <project-dir>           # offline inventory, Python 3.11+
node <skill-dir>/scripts/probe.mjs                             # ML-DSA-65 round trip in local Node Web Crypto
node <skill-dir>/scripts/probe.mjs --jose-project <project>    # JWT sign, public JWK import, modified-token rejection
```

The probes need Node 24.7 or later. On an older Node they stop at `generate-key` with `NotSupportedError`, which describes that Node and nothing about the project. Check `node --version` first and use a newer installed Node if there is one. `--jose-project` needs the project's dependencies installed. If they are not, report the probe as not run.

## Phase 1: Inventory

Run `review.py`. Its automated coverage is JavaScript, TypeScript, shell, npm and pnpm lockfiles, and common Vercel and Wrangler config. Fill the gaps with targeted source and config reads, including other languages when present.

Each app's `checks` carry a status: `documented-support`, `change-required`, `needs-deployment-evidence`, `trace-required`, or `version-unresolved`. Findings are source locations with a `signal` name. Both are leads. For each one, trace the call and classify what it does: signing, key establishment, a symmetric secret, or randomness.

Done when every match is classified and every `scan_issues` entry is resolved or reported.

## Phase 2: Map each flow

For each signing or key-establishment flow, find the signer, every verifier, key distribution, the token or message transport, and the hosting boundary. Read lockfiles, runtime configuration, and whatever deployment metadata the session can reach. Keep locally pinned versions separate from deployed builds, since a `.nvmrc` does not say what the function runs. Identify which service controls each dependency and the production environment's effective settings.

Done when each flow has a named signer, verifier set, transport, and runtime, or the specific unknown is written down.

## Phase 3: Resolve compatibility

Look up official release notes, runtime or vendor documentation, and the applicable standard for the exact operation and format. The [compatibility guidance](references/compatibility.md) has starting points for JOSE, Node, Vercel, Workers, and TLS. Reconcile that evidence with the project and name the required version, config change, or alternative.

Measure payloads when size could block adoption. An ML-DSA-65 signature alone is 4,412 base64url characters, which already exceeds a 4,096-byte cookie. In an `Authorization` header the token is about 4.6 KB before real claims, so check the header limits of every proxy and client on the path, many of which default to 8 KB.

Done when each flow has a decision backed by a source for the exact version in use.

## Phase 4: Probe

Run the feasible probes yourself with synthetic inputs. Reuse the application's actual verifier when it can be exercised safely. When the verifier has to change before it can accept the target algorithm, probe a patched copy outside the project with its key source stubbed, and label the result as a patched copy.

A Node probe covers Node. For a Cloudflare Worker it shows the library works and leaves the runtime open: verify Workers behavior in a Worker preview or a local `workerd` recent enough to know the `webcrypto_modern_algorithms` flag. Older builds refuse to start with "No such compatibility flag", which is a tooling result and not a verdict on the deployed Worker. For a supplied endpoint, use the TLS check in the reference.

Done when each decision is backed by a probe, or the report states why the probe could not run and what access would allow it.

## Decisions

Give each flow one decision. When more than one applies, use the first that fits in this order: change required, blocked by a limit, needs deployment evidence, ready. Put the rest under "Still to verify".

| Decision | Meaning | Example |
| --- | --- | --- |
| Ready | The exact versions support the target, and a probe in the matching environment confirmed it | `jose` 6.1.0 on Node 24.7, JWT in an `Authorization` header, probe signs, verifies, and rejects a modified token |
| Change required | A specific version, flag, or design change is needed | `jose` locked at 5.x. Production Wrangler environment overrides flags without the modern Web Crypto flag |
| Blocked by a limit | Support exists but a measured limit rules the profile out | Session JWT stored in a cookie: the ML-DSA-65 signature exceeds 4,096 bytes before claims. Consider a server-side or opaque session |
| Needs deployment evidence | Local facts agree, and one fact lives in the deployed environment | `.nvmrc` pins Node 24, and the Vercel function's `process.version` has not been read |
| Not a migration target | The use is symmetric or random | `crypto.randomBytes` session ID, HMAC-SHA256 webhook MAC |

## What is not a finding

- Random byte generation, HMAC, symmetric encryption, and hashing. For a CSPRNG-generated opaque token, assess it as a symmetric secret: entropy, storage, and rotation.
- Throwaway keys in tests and fixtures.
- An algorithm a dependency supports and the project never calls.
- A scanner match you have not traced to a caller.

## Report

```markdown
# Post-quantum readiness: <project>

**Answer:** <one or two sentences that answer the user's question>

## Scope
<paths and flows reviewed> | <left out and why>

## Decisions
| Flow | Current | Target | Decision | Deciding fact |
| --- | --- | --- | --- | --- |

## <Flow>
**Where:** `path:line`, <library and locked version>, <runtime>
**Flow:** signer <who> | verifiers <who> | keys <how distributed> | transport <header, cookie, ...> | runtime <per environment>
**Sources:** <release note, vendor doc, or standard, with link>
**Tests run:**
- <command> in <runtime and version>: <result>
**Change:** <exact version, flag, or code change>
**Rollout:** 1. verifiers and key distribution 2. new key under a distinct ID 3. switch issuance 4. retire legacy after <condition>
**Still to verify:** <fact>, <where it lives>

## Not migration targets
- `path:line`: <use> (<symmetric | random>)
```

Mark each piece of evidence as source read, standard, vendor documentation, local reproduction, or deployment observation, and scope conclusions to the paths tested. If access prevented a probe, name the dependency, target, or fact still needed.
