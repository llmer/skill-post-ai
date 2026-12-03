# Post-AI

[![skills.sh](https://skills.sh/b/llmer/skill-post-ai)](https://skills.sh/llmer/skill-post-ai)

Upgrade the cryptography your software relies on. Inventory the paths that use it, plan a supported post-quantum migration, and verify the change for a specific release. Post-AI works as an agent skill and a local CLI for engineering teams.

## Install

Run from the project you want to review.

```sh
npx skills add llmer/skill-post-ai --skill post-ai
```

Choose your agent when prompted. Ask [`post-ai`](skills/post-ai/SKILL.md) to map your TLS hops, plan a signing upgrade, or check how a cryptographic advisory affects your project. The skill uses a team-owned policy and local evidence files.

Install [`pqc-review`](skills/pqc-review/SKILL.md) for optional source discovery and synthetic JOSE compatibility probes. It also works independently for focused migration reviews.

```sh
npx skills add llmer/skill-post-ai --skill pqc-review
```

For manual installation, copy the chosen skill folder from `skills/` into `.agents/skills/` for Codex or `.claude/skills/` for Claude Code.

## Run the end-to-end demo

The sample uses Python 3.11+, current Node with ML-DSA Web Crypto support, and its locked `jose` dependency. It uses throwaway keys and exercises the actual sample issuer and verifier.

```sh
npm ci --prefix samples/crypto-upgrade
python3 samples/crypto-upgrade/demo.py
```

The RS256 baseline blocks the migration gate. ML-DSA-65 passes with the sample's legacy overlap and transport budget. Reusing that evidence for the next release blocks as stale. The demo also maps an RS256 review to its declared asset and owner.

## Use it on your project

Start from the [example policy](samples/crypto-upgrade/post-ai.json) and [team workflow](skills/post-ai/references/workflow.md). The CLI can import a source scan, export a CycloneDX CBOM, make a migration plan, observe one direct TLS endpoint, run a trusted project check, evaluate a release gate, and map reviewed advisories to the inventory. Keep private keys and real customer data in your existing systems.

```sh
python3 skills/post-ai/scripts/post_ai.py inventory --policy samples/crypto-upgrade/post-ai.json
python3 skills/post-ai/scripts/post_ai.py plan --policy samples/crypto-upgrade/post-ai.json --release demo
python3 skills/post-ai/scripts/post_ai.py --help
```

For teams, [the sample guide](samples/crypto-upgrade/README.md) shows how to pass a deployment identity into a check, save its evidence, and enforce the same policy in CI. The [migration recipes](skills/post-ai/references/cryptography.md) cover hybrid TLS, application signatures, and key wrapping.

## Run the discovery skill locally

The PQC scanner runs offline with Python 3.11+. The Node probe uses throwaway keys. Its optional JWT mode loads `jose` from the selected project's installed dependencies, so use a trusted installation.

```sh
python3 skills/pqc-review/scripts/review.py samples/vercel-jwt
python3 skills/pqc-review/scripts/review.py samples/cloudflare-jwt
python3 skills/pqc-review/scripts/review.py samples/random-token
node skills/pqc-review/scripts/probe.mjs
node skills/pqc-review/scripts/probe.mjs --jose-project path/to/project
python3 -m unittest discover -s tests -v
```

The discovery fixtures cover JWT cookies and runtime versions on Vercel, Worker flags and remote JWKS on Cloudflare, and opaque tokens and HMAC. Deployment verification uses the authorized target and environment identified in policy.

## License

[MIT](LICENSE)
