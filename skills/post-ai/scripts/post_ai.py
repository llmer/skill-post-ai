#!/usr/bin/env python3
"""Local cryptography inventory, migration planning, and release verification."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path, PurePosixPath
import sys
from urllib.parse import urlparse

# Keep invocations read-only in the installed skill folder.
sys.dont_write_bytecode = True

from crypto_observe import observe_tls, run_check
from crypto_policy import (ALGORITHM, KINDS, SCHEMA, SIGNATURE_CHARS, InputError, algorithms, allowed_algorithm, cyclonedx, decide,
                           identifier, integer, load_evidence, load_policy, make_evidence, migration, require, results, versioned)


MAX_INPUT_BYTES = 5_000_000


def read_json(path):
    try:
        with path.open("rb") as source:
            contents = source.read(MAX_INPUT_BYTES + 1)
        require(len(contents) <= MAX_INPUT_BYTES, f"JSON input is too large: {path.name}.")
        return json.loads(contents)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise InputError(f"Cannot read JSON input: {path.name}.") from error


def get_asset(policy, asset_id):
    require(asset_id in policy["assets"], "Asset is absent from the policy.")
    return policy["assets"][asset_id]


def candidates(scan):
    require(isinstance(scan, dict) and scan.get("evidence") == "local-source-and-config"
            and isinstance(scan.get("findings"), list), "Expected an inventory from the pqc-review scanner.")
    rows = []
    for finding in scan["findings"]:
        require(isinstance(finding, dict), "Invalid source finding.")
        signal = identifier(finding.get("signal"), "source signal")
        path = finding.get("file")
        require(isinstance(path, str) and bool(path) and not any(ord(char) < 32 for char in path), "Invalid source path.")
        relative = PurePosixPath(path)
        require(not relative.is_absolute() and ".." not in relative.parts and "\\" not in path, "Expected a relative source path.")
        row = {"signal": signal, "file": path, "line": integer(finding.get("line"), "line", 1, 10_000_000)}
        if "algorithms" in finding:
            row["algorithms"] = algorithms(finding["algorithms"], "source algorithms")
        rows.append(row)
    return rows


def preflight(asset, probe):
    require(asset["kind"] == "jwt-signing", "JWT preflight requires a JWT signing asset.")
    require(isinstance(probe, dict) and probe.get("evidence") == "local-runtime"
            and probe.get("mode") == "jose-roundtrip", "Expected a pqc-review jose-roundtrip probe.")
    algorithm = probe.get("algorithm")
    require(isinstance(algorithm, str) and bool(ALGORITHM.fullmatch(algorithm)), "Invalid probe algorithm.")
    report = {"asset": asset["id"], "scope": "local-library-preflight", "algorithm": algorithm,
              "node": identifier(probe.get("node"), "Node version"), "status": "candidate"}
    if probe.get("result") != "passed" or probe.get("verified") is not True or probe.get("rejectedModified") is not True:
        report.update(status="blocked", reason="The local JOSE round trip did not pass.")
    elif not allowed_algorithm(asset, algorithm):
        report.update(status="blocked", reason="The candidate algorithm does not meet the asset policy.")
    else:
        report["jwt_bytes"] = integer(probe.get("jwtBytes"), "JWT bytes", 1, 1_000_000)
        limit = asset.get("max_transport_bytes")
        if limit is not None and report["jwt_bytes"] > limit:
            report.update(status="blocked", reason="The synthetic JWT alone exceeds the transport budget.")
        else:
            report["reason"] = "Exercise the actual verifier and measure its full transport in the project check."
    return report


def impact(policy, rows, advisory):
    versioned(advisory)
    advisory_id = identifier(advisory.get("id"), "advisory id")
    source = advisory.get("source")
    require(isinstance(source, str) and 0 < len(source) <= 400, "An advisory source URL is required.")
    try:
        url = urlparse(source)
        require(url.scheme == "https" and bool(url.hostname) and not url.username and not url.password and not url.query,
                "Use a public HTTPS source URL without credentials or a query string.")
    except ValueError as error:
        raise InputError("Use a public HTTPS source URL without credentials or a query string.") from error
    affected = {name.casefold() for name in algorithms(advisory.get("algorithms"), "affected algorithms", required=True)}
    kind = advisory.get("kind")
    if kind is not None:
        require(isinstance(kind, str) and kind in KINDS, "Unsupported advisory asset kind.")
    matches = []
    unknown = []
    for asset in rows:
        if kind and asset["kind"] != kind:
            continue
        bases = {"declared": asset["current_algorithms"], "policy_target": asset["required_algorithms"]}
        if asset.get("observed_algorithm"):
            bases["observed"] = [asset["observed_algorithm"]]
        matched = {basis: [name for name in values if name.casefold() in affected] for basis, values in bases.items()}
        matched = {basis: values for basis, values in matched.items() if values}
        if matched:
            matches.append({"asset": asset["id"], "owner": asset["owner"], "environment": asset["environment"],
                            "priority": asset["priority"], "matches": matched})
        if not asset["current_algorithms"] and not asset.get("observed_algorithm"):
            unknown.append(asset["id"])
    return {"project": policy["project"], "advisory": advisory_id, "source": source, "matches": matches,
            "assets_without_current_algorithm_evidence": unknown, "match_scope": "exact algorithm names in this policy and its current evidence"}


def parser_for_cli():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    inventory = commands.add_parser("inventory", help="List declared assets and optional local source candidates")
    inventory.add_argument("--scan-report", type=Path)
    inventory.add_argument("--format", choices=("json", "cyclonedx"), default="json")
    commands.add_parser("plan", help="Prioritize migration actions for an intended release")
    commands.add_parser("gate", help="Evaluate the required release controls")
    commands.add_parser("impact", help="Map an advisory's exact algorithms to this project").add_argument("--advisory", type=Path, required=True)
    tls = commands.add_parser("observe-tls", help="Verify one policy-defined TLS endpoint")
    tls.add_argument("--openssl", default="openssl", help="Path to a trusted OpenSSL executable")
    check = commands.add_parser("run-check", help="Run a trusted project-owned check and record the observed result")
    check.add_argument("--cwd", type=Path, default=Path.cwd())
    check.add_argument("command", nargs=argparse.REMAINDER)
    commands.add_parser("preflight-jwt", help="Interpret a local pqc-review JOSE probe").add_argument("--probe", type=Path, required=True)
    for name, command in commands.choices.items():
        command.add_argument("--policy", type=Path, default=Path("post-ai.json"))
        if name in {"plan", "gate", "impact", "observe-tls", "run-check"}:
            command.add_argument("--release", required=True, help="Exact release identity, normally the tested Git SHA")
        if name in {"observe-tls", "run-check", "preflight-jwt"}:
            command.add_argument("--asset", required=True)
        if name in {"observe-tls", "run-check"}:
            command.add_argument("--timeout", type=int, default=15 if name == "observe-tls" else 120)
        if name in {"plan", "gate", "impact"}:
            command.add_argument("--evidence", type=Path, action="append", default=[])
    return parser


def execute(args, now):
    policy = load_policy(read_json(args.policy))
    if args.action == "inventory":
        if args.format == "cyclonedx":
            require(args.scan_report is None, "CycloneDX export uses the declared inventory. Review source candidates in JSON first.")
            return cyclonedx(policy), 0
        scan = candidates(read_json(args.scan_report)) if args.scan_report else []
        return {"schema_version": SCHEMA, "project": policy["project"], "declared_assets": list(policy["assets"].values()),
                "source_candidates": scan, "source_inventory_included": args.scan_report is not None}, 0
    if args.action == "preflight-jwt":
        report = preflight(get_asset(policy, args.asset), read_json(args.probe))
        return report, 1 if report["status"] == "blocked" else 0

    release = identifier(args.release, "release")
    if args.action in {"observe-tls", "run-check"}:
        asset = get_asset(policy, args.asset)
        timeout = integer(args.timeout, "timeout", 1, 600)
        expected_method = "tls-handshake" if args.action == "observe-tls" else "project-check"
        require(asset["method"] == expected_method, "Command does not match the evidence method in policy.")
        if args.action == "observe-tls":
            facts = observe_tls(asset, args.openssl, timeout)
        else:
            command = args.command[1:] if args.command[:1] == ["--"] else args.command
            require(bool(command) and args.cwd.is_dir(), "Provide a trusted project command and an existing work directory.")
            facts = run_check(asset, release, command, args.cwd, timeout)
        output = make_evidence(policy, asset, release, facts, datetime.now(timezone.utc))
        status, _ = decide(asset, facts)
        return output, {"verified": 0, "blocked": 1, "unknown": 2}[status]

    observed = [load_evidence(read_json(path)) for path in args.evidence]
    rows = results(policy, release, observed, now)
    if args.action == "impact":
        return impact(policy, rows, read_json(args.advisory)), 0
    output = {"schema_version": SCHEMA, "project": policy["project"], "release": release, "assets": rows}
    if args.action == "gate":
        required = [row for row in rows if row["enforce"]]
        output["gate_passed"] = bool(required) and all(row["status"] == "verified" for row in required)
        output["required_assets"] = len(required)
        return output, 0 if output["gate_passed"] else 1

    for row in rows:
        if row["status"] != "verified":
            row["next_steps"], row["sources"] = migration(row)
        if "max_transport_bytes" in row:
            row["signature_exceeds_budget"] = [name for name in row["required_algorithms"]
                                               if SIGNATURE_CHARS.get(name.upper(), 0) > row["max_transport_bytes"]]
    return output, 0


def main():
    parser = parser_for_cli()
    args = parser.parse_args()
    try:
        output, status = execute(args, datetime.now(timezone.utc))
    except InputError as error:
        parser.error(str(error))
    print(json.dumps(output, indent=2))
    return status


if __name__ == "__main__":
    sys.exit(main())
