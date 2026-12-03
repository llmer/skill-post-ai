# Post-quantum readiness skill

[`pqc-review`](skills/pqc-review/SKILL.md) is an Agent Skill for inspecting a repository, resolving compatibility, and writing a NIST PQC migration plan.

## Install

Run from the project you want to review.

```sh
npx skills add llmer/skill-post-ai --skill pqc-review
```

Choose your agent when prompted, then ask it to review the repository for post-quantum readiness. For manual installation, copy the `skills/pqc-review/` directory into `.agents/skills/` for Codex or `.claude/skills/` for Claude Code.

## Run locally

The scanner runs offline with Python 3.11+. The Node probe uses throwaway keys. Its optional JWT mode loads `jose` from the selected project's installed dependencies, so use a trusted installation.

```sh
python3 skills/pqc-review/scripts/review.py samples/vercel-jwt
python3 skills/pqc-review/scripts/review.py samples/cloudflare-jwt
python3 skills/pqc-review/scripts/review.py samples/random-token
node skills/pqc-review/scripts/probe.mjs
node skills/pqc-review/scripts/probe.mjs --jose-project path/to/project
python3 -m unittest discover -s tests -v
```

The Vercel sample exercises runtime version and JWT cookie size. The Cloudflare sample exercises environment-specific flags and remote JWKS. The token sample covers secure randomness and symmetric authentication. The samples are local fixtures. Deployment observations require access to the corresponding runtime or preview.
