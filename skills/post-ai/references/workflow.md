# Local and team workflow

Run the CLI via `python3 <skill-dir>/scripts/post_ai.py` with Python 3.11 or newer. Commands emit JSON for agents and CI. The standalone skill has no Python package dependencies. The `pqc-review` scanner and its Node probe are optional inputs to `inventory` and `preflight-jwt`.

## Describe a project and its targets

Put a `post-ai.json` in the project. Give each cryptographic operation its own ID. A TLS certificate signature and key agreement on the same connection are separate controls.

```json
{
  "schema_version": 1,
  "project": "customer-api",
  "max_evidence_age_hours": 24,
  "assets": [
    {
      "id": "public-edge",
      "kind": "tls-key-agreement",
      "purpose": "Browser HTTPS to the public edge",
      "owner": "platform",
      "environment": "preview",
      "host": "preview.example.test",
      "port": 443,
      "priority": "high",
      "current_algorithms": ["X25519"],
      "required_algorithms": ["X25519MLKEM768"],
      "enforce": true
    }
  ]
}
```

Supported kinds are `tls-key-agreement`, `tls-authentication`, `jwt-signing`, `artifact-signing`, and `data-key-wrapping`. TLS key agreement defaults to a direct `tls-handshake` and takes `host` and optional `port`. Other kinds use `project-check` and require a `target` ID. A TLS key agreement asset may explicitly use `project-check` for a trusted test of an indirect hop. `current_algorithms` is the team's declared inventory. `required_algorithms` lists the alternatives that may satisfy this control. Set `enforce` after the team agrees this asset is required for release. Set priorities according to data impact and expected migration lead time. JWT assets can declare `max_transport_bytes` and `require_legacy`.

## Run and verify a change

Set a release identifier to the revision tested, usually the exact deployment Git SHA in team CI. Keep separate policies or exact target IDs for distinct environments. The examples use local files for evidence.

```sh
python3 "$post_ai_cli" inventory --policy post-ai.json --scan-report source-scan.json
python3 "$post_ai_cli" plan --policy post-ai.json --release "$release_id"
python3 "$post_ai_cli" observe-tls --policy post-ai.json --asset public-edge --release "$release_id" > edge.json
python3 "$post_ai_cli" gate --policy post-ai.json --release "$release_id" --evidence edge.json
```

The optional `--scan-report` accepts JSON from the `pqc-review` `review.py` script. Source detections are candidates for tracing. Export the declared algorithm inventory with `inventory --policy post-ai.json --format cyclonedx` for a [CycloneDX 1.6 CBOM](https://cyclonedx.org/docs/1.6/json/). Keep observed results in their release evidence files. The TLS command uses an existing trusted OpenSSL executable and the standard certificate trust store. It attempts one handshake to the configured host and port. Use approved endpoints. A failed TLS handshake leaves negotiation unknown. A successful handshake using a group outside the policy blocks that control.

For JWT migration sizing, capture the companion's `probe.mjs --jose-project <path>` output and use `preflight-jwt --policy post-ai.json --asset <id> --probe <file>`. The library probe can expose a transport or runtime blocker. The project check is what establishes behavior for the configured target.

For an application-specific check, run a trusted, explicitly supplied command.

```sh
python3 "$post_ai_cli" run-check --policy post-ai.json --asset session-signing --release "$release_id" \
  --cwd . -- node scripts/check-session.mjs > session.json
python3 "$post_ai_cli" gate --policy post-ai.json --release "$release_id" --evidence session.json
```

The runner sets `POST_AI_ASSET`, `POST_AI_TARGET`, `POST_AI_ENVIRONMENT`, and `POST_AI_RELEASE`. The check emits one JSON object on stdout containing `asset`, `target`, `environment`, and `release` for the path it actually exercised, the `algorithm`, and boolean `valid_accepted` and `invalid_rejected`. Verify the actual target inside the check before reporting that scope. Include `legacy_accepted` when the policy requires it, and measure `transport_bytes` for a configured JWT size limit. Exit nonzero when a control fails. The runner retains only recognized facts and safe diagnostics. Use synthetic keys and data in a trusted test environment.

Use the same checked-out artifact and scoped credentials for the project check and gate. A change to the asset policy, a different target, a release mismatch, or an expired observation invalidates prior evidence. If a deployment config can change independently of the commit, include its revision in the release identifier. Import evidence from a run your team trusts. Evidence files are local run records. Scope release decisions to the exact checks and environments that produced them.

`observe-tls` and `run-check` emit an evidence record even when they return `1` for a blocked control or `2` for unknown evidence. Keep the record for `plan` or `gate`. `gate` returns `0` only when all enforced assets have fresh matching verified evidence, `1` for a gate that did not pass, and `2` for invalid input. Start conversationally or in CI reporting mode, then enforce chosen controls in the team's existing CI or deployment gate.

## Check an advisory

Use a reviewed input with `schema_version`, `id`, a public HTTPS `source`, and an `algorithms` list with exact identifiers. Optional `kind` scopes the query. Run `impact --policy post-ai.json --release "$release_id" --advisory advisory.json` and include `--evidence` files if available. It reports declared, observed, and planned algorithm matches with owners. Treat an algorithm match as a lead. Validate libraries, parameter sets, and advisory conditions before assigning impact.
