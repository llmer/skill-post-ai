# Crypto upgrade sample

This local example uses the project's actual signing and verification functions with synthetic keys and claims. It stages ML-DSA-65 support while accepting a synthetic legacy RS256 token, rejects modified content, and measures the complete Authorization header line. Its policy allows an 8,192-byte line. The example edge hostname is a placeholder for inventory and planning.

```sh
npm ci --prefix samples/crypto-upgrade
python3 samples/crypto-upgrade/demo.py
```

Use a Node release with ML-DSA Web Crypto support. The `--node` option selects a different Node executable. The sample advisory illustrates exact matching against a declared RS256 use under NIST's transition guidance.

## Example release check in your own CI job

Set `post_ai_cli` to your pinned installed copy of `post_ai.py` and `release_id` to the exact revision or deployment identity your test exercises. This example runs in a trusted project checkout with dependencies installed. Save the evidence file with your existing CI artifact retention and scope it to your team.

```sh
release_id=$(git rev-parse HEAD)
post_ai_cli=skills/post-ai/scripts/post_ai.py
evidence_dir=$(mktemp -d)

python3 "$post_ai_cli" run-check --policy samples/crypto-upgrade/post-ai.json \
  --asset session-signing --release "$release_id" --cwd samples/crypto-upgrade \
  -- node check.mjs after > "$evidence_dir/session.json" || check_status=$?

if [ "${check_status:-0}" -ne 0 ]; then
  printf 'Project check returned %s\n' "$check_status"
fi
python3 "$post_ai_cli" gate --policy samples/crypto-upgrade/post-ai.json \
  --release "$release_id" --evidence "$evidence_dir/session.json"
```

In your project, replace `check.mjs` with a trusted test of the real signing or encryption path and replace policy and target IDs with your own. Check the [test contract](../../skills/post-ai/references/workflow.md) for the result fields. If provider configuration can change independently of a code commit, bind the test and gate to that configuration revision too.
