---
name: post-ai
description: Inventory cryptography, plan post-quantum upgrades, verify migrations, and assess the impact of new cryptographic advisories. Use for NIST PQC readiness, crypto agility, hybrid TLS, JWT or signing migrations, and release checks that prove a cryptographic control for a specific deployment.
---

# Post-AI cryptography upgrades

Identify what the project protects with cryptography, decide which paths need to change, and help the team prove each change at the right boundary. Start with the scope the user supplied. Keep source, credentials, and test artifacts local by default.

1. **Inventory the actual paths.** Trace each relevant network hop, signer and verifier, key provider, or stored-data format from code and deployment configuration. Record owner, purpose, environment, current algorithm, target algorithm, and how to verify the change. Correlate local detections with the shipped paths. If `pqc-review` is installed, run its read-only scanner and import its JSON as source candidates. The [team workflow](references/workflow.md) shows how to create `post-ai.json` and run the CLI.
2. **Plan the change.** Resolve exact library, provider, and peer support with official sources and approved local checks. Prioritize long-lived confidential data and difficult-to-rotate trust roots according to the project. Use [migration recipes](references/cryptography.md) for hybrid TLS, signatures, JWTs, and encrypted data. When the user authorizes a code or configuration change, implement the smallest compatible step and add the project check needed for verification. Preserve deliberate migration overlap and make the retirement condition explicit.
3. **Verify and gate.** Use `scripts/post_ai.py observe-tls` for one approved direct TLS endpoint, or `run-check` for a trusted project-owned command with synthetic inputs and both positive and negative controls. Use `preflight-jwt` for a local JOSE capability check. Run `plan` and `gate` with the same release identifier and evidence files. Distinguish the tested client-to-target handshake, the actual project check, and a library-only preflight. A direct probe to an origin establishes what the probe negotiated, while a proxy-to-origin conclusion needs evidence from that connection.
4. **Respond to change.** Run `impact` against a reviewed advisory and name the affected asset owners and evidence gaps. Confirm advisory applicability using its conditions and the actual versions. Refresh evidence when the scoped release, configuration, or policy changes.

Return the exact paths covered, compatibility findings and sources, concrete changes, and gate results. Label deployment evidence separately from source, documentation, and local fixtures. An independent install of this skill supports the team workflow. The `pqc-review` companion provides optional source discovery and JOSE probes.
