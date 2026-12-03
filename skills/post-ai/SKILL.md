---
name: post-ai
description: Plan, implement, and release-gate post-quantum cryptography migrations with a team-owned policy and evidence files. Use when the user says "post-quantum", "PQC", "quantum-safe", "harvest now, decrypt later", "crypto agility", "cryptographic inventory", or "CBOM"; wants to move TLS to hybrid X25519MLKEM768 (ML-KEM, FIPS 203) or JWTs and signatures to ML-DSA (FIPS 204); needs a CI gate that proves a cryptographic control for a specific release; or asks whether a cryptographic advisory affects their project. For a one-off, read-only readiness scan of a single codebase, use pqc-review. Not for general crypto bug hunting such as nonce reuse, password hashing, or weak cipher modes.
license: MIT
metadata:
  author: llmer
  version: "0.2.0"
---

# Post-AI cryptography upgrades

Identify what the project protects with cryptography, decide which paths need to change, and help the team prove each change at the right boundary. Work from the scope the user supplied. Source, credentials, and test artifacts stay local.

The work runs in four phases around one policy file, `post-ai.json`, and the bundled CLI. A phase is finished when its "done when" condition holds. Enter at the phase the request needs: an advisory question can go straight to phase 4 if a policy already exists.

## Authorization

Three commands act outside the repository, so each needs a go-ahead that covers that specific action.

- `observe-tls` opens one TLS connection to the host in the policy. Use it for endpoints the user owns or has approved for testing.
- `run-check` executes a command the user supplies. Run project-owned checks from a trusted checkout, with synthetic keys and data.
- Code and configuration changes happen after the user asks for them. Inventory, planning, and gating are read-only.

Private keys, production tokens, and customer data stay in the team's existing systems. Leave them out of evidence files and reports.

## The loop

```sh
post_ai_cli="<skill-dir>/scripts/post_ai.py"    # Python 3.11+, no package dependencies
python3 "$post_ai_cli" inventory --policy post-ai.json [--scan-report source-scan.json] [--format cyclonedx]
python3 "$post_ai_cli" plan --policy post-ai.json --release "$release" [--evidence <id>.json]
python3 "$post_ai_cli" observe-tls --policy post-ai.json --asset <id> --release "$release" > <id>.json
python3 "$post_ai_cli" run-check --policy post-ai.json --asset <id> --release "$release" --cwd . -- <command> > <id>.json
python3 "$post_ai_cli" gate --policy post-ai.json --release "$release" --evidence <id>.json [--evidence ...]
python3 "$post_ai_cli" impact --policy post-ai.json --release "$release" --advisory advisory.json
```

Every command prints JSON. Exit codes:

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `observe-tls`, `run-check` | Control verified | Control blocked | Result unknown |
| `gate` | Every enforced asset verified | Any enforced asset blocked, unknown, or stale | Invalid input |
| `inventory`, `plan`, `impact` | Report produced | | Invalid input |

`observe-tls` and `run-check` write an evidence record on `1` and `2` as well, so keep the file.

`$release` is the exact revision under test, normally the deployment Git SHA. If the project has no revision to cite, ask for one, or use a clearly labelled local identifier and say in the report that it is not a real release. The [team workflow](references/workflow.md) has the policy schema, the check output contract, and CI usage.

## Phase 1: Inventory the actual paths

Trace each relevant network hop, signer and verifier, key provider, or stored-data format from code and deployment configuration. For each one, record owner, purpose, environment, current algorithm, target algorithm, and how the change will be verified. Give every cryptographic operation its own asset: certificate authentication and key agreement on the same connection are two assets.

If `pqc-review` is installed (normally a sibling directory of this skill), run its read-only scanner, `scripts/review.py <project-dir>`, and pass the JSON to `inventory --scan-report`. Scanner detections are leads. Correlate each with a shipped path before it becomes an asset.

Done when `post-ai.json` exists, `inventory` accepts it, and every in-scope path is either an asset or listed as out of scope with the reason.

## Phase 2: Plan the change

Resolve exact library, provider, and peer support from official sources and approved local checks. The [migration recipes](references/cryptography.md) cover hybrid TLS, JWTs and other signatures, and key wrapping. Prioritize long-lived confidential data and trust roots that are slow to rotate, since those are the ones exposed to harvest-now-decrypt-later and long lead times.

When the user asks for a change, implement the smallest compatible step and add the project check that will verify it. Preserve deliberate migration overlap and state the condition that retires the legacy algorithm.

Done when `plan` lists every asset, and each one has a named next step, an owner, and either a source that supports the target algorithm or the specific fact still missing.

## Phase 3: Verify and gate

Collect one evidence file per asset, then run `gate` with the same release identifier.

| Asset kind | Evidence command | What it establishes |
| --- | --- | --- |
| `tls-key-agreement` | `observe-tls` | The group one direct, certificate-verified TLS 1.3 handshake negotiated |
| `jwt-signing`, `artifact-signing`, `data-key-wrapping`, `tls-authentication` | `run-check` | What the project's own check observed: valid input accepted, modified input rejected |
| `jwt-signing` sizing | `preflight-jwt --asset <id> --probe <file>` | A local library and transport-size preflight. It informs the plan and does not satisfy the gate |

Read a project check before relying on it. It needs a positive and a negative control, because a verifier that accepts everything also accepts the new algorithm. Note what it actually exercises: a check that generates its own keys and picks its own algorithm shows the code path works, and says less about what the deployed issuer signs with.

`run-check` keeps only the recognized result fields and drops the check's stderr. When it reports `invalid-check-output`, run the same check command directly to see the error. The usual cause is a runtime without the algorithm: ML-DSA in Web Crypto needs Node 24.7 or later, and the `node` on `PATH` decides the result. Record the runtime version next to the evidence.

A direct probe to an origin shows what that probe negotiated. A proxy-to-origin conclusion needs evidence from that connection.

Done when `gate` exits `0`, or when every asset that is not `verified` is reported with its status and reason.

## Phase 4: Respond to change

Run `impact` against a reviewed advisory. It matches declared, observed, and planned algorithms and names the asset owners. A match is a lead: confirm applicability against the advisory's conditions and the actual library versions and parameter sets before assigning impact.

Evidence belongs to one release. A new release, a changed asset policy, a different target, or evidence older than the policy's limit makes it `stale`, and the fix is to collect it again. To show the user what the next release will do, pass today's evidence to `gate` with a different release identifier and report the result.

Done when each matched asset is marked affected, not affected, or undetermined, with the deciding fact.

## Reading results

| Status | Meaning | Example |
| --- | --- | --- |
| `verified` | Fresh evidence for this release shows a required algorithm on the declared target | `run-check` for `session-signing` reports `ML-DSA-65`, `valid_accepted` and `invalid_rejected` true, and 5,900 transport bytes against an 8,192 limit |
| `blocked` | Evidence shows the control is not met | The handshake to `public-edge` succeeded and negotiated `X25519`. The session check still reports `RS256` |
| `unknown` | No usable evidence | No evidence file for the asset. The check crashed because the runtime lacks the algorithm. The handshake failed, which leaves negotiation undetermined |
| `stale` | Evidence exists for another release or is too old | Last week's `session.json` passed to the gate for today's SHA |

Report `unknown` and `stale` as they are. A failed handshake is not a negative result, and old evidence is not a pass.

## What is not a migration target

- Symmetric encryption, hashes, HMAC, and CSPRNG-generated opaque tokens. Shor's algorithm does not apply. Assess key length, storage, and rotation for the actual use.
- Throwaway keys in tests and fixtures.
- A library that supports a classical algorithm the project never calls. Trace the call first.
- A provider-managed hop the team cannot configure. Record it with its owner and the provider's stated support. Leave `enforce` off until the team can verify it.

## Report

```markdown
# Cryptography upgrade: <project> @ <release>

## Scope
<paths covered> | <paths left out and why>

## Assets
| Asset | Kind | Owner | Environment | Current | Required | Status | Evidence (file, basis, runtime) |
| --- | --- | --- | --- | --- | --- | --- | --- |

## Compatibility findings
- <asset>: <library, runtime, or provider version> supports / lacks <operation>. Source: <link>. Basis: <documentation | local reproduction | deployment observation>

## Changes
- <file or setting>: <what changed, or what is proposed and awaiting approval>

## Gate
<passed | not passed> for <release>. Blocking: <asset: reason>

## Advisory impact (when an advisory was checked)
- <asset>: <affected | not affected | undetermined>. Deciding fact: <version, parameter set, or advisory condition>

## Still needed
- <asset>: <the dependency, target, or fact>, <who can supply it>
```

Label every piece of evidence with its basis: documentation, local reproduction, or deployment observation. The gate passes on whatever evidence matches the policy's declared target and environment, so a pass for a `local` environment or a fixture with synthetic keys is a local result. Say so next to the gate line, and list the deployment evidence still needed.
