"""Exercise an actual local JWT upgrade with synthetic keys and a release gate."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


SAMPLE = Path(__file__).resolve().parent
CLI = SAMPLE.parents[1] / "skills/post-ai/scripts/post_ai.py"


def run(action, *args, expected=0):
    result = subprocess.run([sys.executable, str(CLI), action, "--policy", str(SAMPLE / "post-ai.json"), *args],
                            text=True, capture_output=True, check=False)
    if result.returncode != expected:
        details = result.stdout or result.stderr
        raise SystemExit(f"{action} returned {result.returncode}; expected {expected}. {details}")
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", default="node", help="Node with ML-DSA support")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="post-ai-demo-") as directory:
        summary = {}
        for phase, exit_code in (("before", 1), ("after", 0)):
            release = f"demo-{phase}"
            observed = run("run-check", "--asset", "session-signing", "--release", release, "--cwd", str(SAMPLE),
                           "--", args.node, "check.mjs", phase, expected=exit_code)
            evidence = Path(directory) / f"{phase}.json"
            evidence.write_text(json.dumps(observed), encoding="utf-8")
            gate = run("gate", "--release", release, "--evidence", str(evidence), expected=exit_code)
            session = next(asset for asset in gate["assets"] if asset["id"] == "session-signing")
            summary[phase] = {"gate_passed": gate["gate_passed"], "status": session["status"],
                              "algorithm": session["observed_algorithm"], "transport_bytes": session["transport_bytes"]}
        stale = run("gate", "--release", "demo-next-release", "--evidence", str(evidence), expected=1)
        stale_session = next(asset for asset in stale["assets"] if asset["id"] == "session-signing")
        summary["next_release"] = {"gate_passed": stale["gate_passed"], "status": stale_session["status"]}
        summary["advisory"] = run("impact", "--release", "demo-after", "--evidence", str(evidence),
                                  "--advisory", str(SAMPLE / "advisory.json"))["matches"]
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
