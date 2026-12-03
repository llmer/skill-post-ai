# Post-AI

Security release reviews for builders shipping software with AI. Trace who can reach sensitive data or actions, decide what needs fixing before release, and verify the proposed change with evidence from your project.

## Install

Run from the project you want to review.

```sh
npx skills add llmer/skill-post-ai --skill post-ai
```

Choose your agent when prompted. Ask it to review an app, a release diff, or a specific path. [`post-ai`](skills/post-ai/SKILL.md) covers application and deployment security, shipped AI features, and cryptographic migration. It loads guidance for the paths it finds in your project.

For a focused post-quantum migration, install [`pqc-review`](skills/pqc-review/SKILL.md) independently.

```sh
npx skills add llmer/skill-post-ai --skill pqc-review
```

For manual installation, copy the chosen skill folder from `skills/` into `.agents/skills/` for Codex or `.claude/skills/` for Claude Code.

## Try it

- “Review this release diff for security. What would you fix before shipping?”
- “Trace what the model can cause this workflow to send, write, or disclose.”
- “Can these JWT issuers and verifiers move to ML-DSA on the runtimes we actually use?”

## Run locally

The PQC scanner runs offline with Python 3.11+. The Node probe uses throwaway keys. Its optional JWT mode loads `jose` from the selected project's installed dependencies, so use a trusted installation.

```sh
python3 skills/pqc-review/scripts/review.py samples/vercel-jwt
python3 skills/pqc-review/scripts/review.py samples/cloudflare-jwt
python3 skills/pqc-review/scripts/review.py samples/random-token
node skills/pqc-review/scripts/probe.mjs
node skills/pqc-review/scripts/probe.mjs --jose-project path/to/project
python3 -m unittest discover -s tests -v
node --test samples/agent-draft/reply.test.mjs
```

The local fixtures cover JWT cookies and runtime versions on Vercel, Worker flags and remote JWKS on Cloudflare, opaque tokens and HMAC, and a model draft workflow with separate delivery approval. Deployment observations require access to the corresponding runtime or preview.
