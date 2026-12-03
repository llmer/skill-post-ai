#!/usr/bin/env python3
"""Collect local, read-only evidence for a post-quantum migration review."""

import argparse
import json
import os
from pathlib import Path
import re
import tomllib


NODE_DOCS = "https://nodejs.org/download/release/v24.7.0/docs/api/webcrypto.html"
JOSE_DOCS = "https://github.com/panva/jose/releases/tag/v6.1.0"
WORKERS_DOCS = "https://developers.cloudflare.com/workers/configuration/compatibility-flags/#web-crypto-modern-algorithms"
VERCEL_DOCS = "https://vercel.com/docs/functions/runtimes/node-js/node-js-versions"
RFC_9964 = "https://www.rfc-editor.org/rfc/rfc9964.html#section-5"
WORKERS_FLAG = "webcrypto_modern_algorithms"
MAX_BYTES = 2_000_000
VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+][a-zA-Z0-9.-]+)?")
VERSION_RANGE = re.compile(r"[vVxX0-9. ~^<>=*|+-]{1,64}")
EXCLUDED_DIRS = {"node_modules", "dist", "build", "out", "coverage", "vendor", "target", "__pycache__"}
SOURCE_EXTENSIONS = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".sh", ".bash", ".zsh"}
JWS_ALGORITHM = r"(?:RS|PS|HS)(?:256|384|512)|ES(?:256K|256|384|512)|EdDSA|Ed25519|Ed448|ML-DSA-(?:44|65|87)"
QUOTED_JWS_ALGORITHM = rf"""(?:'(?:{JWS_ALGORITHM})'|"(?:{JWS_ALGORITHM})")"""
JWT_ALLOWLIST = re.compile(
    rf"\balgorithms\s*:\s*\[\s*({QUOTED_JWS_ALGORITHM}(?:\s*,\s*{QUOTED_JWS_ALGORITHM})*)\s*,?\s*\]"
)
JWT_ALGORITHMS = re.compile(QUOTED_JWS_ALGORITHM)
SIGNALS = {
    "asymmetric-jwt": r"['\"](?:RS|PS|ES)(?:256|384|512|256K)['\"]|['\"]EdDSA['\"]",
    "jwt-signer": r"\b(?:new\s+SignJWT\s*\(|jwt\.sign\s*\()",
    "jwt-verifier": r"\b(?:jwtVerify|jwt\.verify)\s*\(",
    "remote-jwks": r"\bcreateRemoteJWKSet\s*\(",
    "jwt-in-cookie-candidate": r"\bcookies?\s*(?:\(\s*\))?\s*\.\s*(?:get|set)\s*\(|\bSet-Cookie\b",
    "bearer-header-candidate": r"\bAuthorization\b|\bBearer\s",
    "secure-random": r"\bopenssl\s+rand\b|\b(?:randomBytes|getRandomValues|randomUUID)\s*\(",
    "symmetric-hmac": r"\bcreateHmac\s*\(|['\"]HS(?:256|384|512)['\"]",
    "public-key-generation": r"\bopenssl\s+(?:genpkey|genrsa|ecparam)\b|\bgenerateKeyPair(?:Sync)?\s*\(",
    "public-key-encryption": r"\b(?:privateDecrypt|publicEncrypt)\s*\(|\bopenssl\s+pkeyutl\b[^\n]*\s-(?:encrypt|decrypt)\b",
    "pqc-algorithm": r"\b(?:ML-DSA-(?:44|65|87)|ML-KEM-(?:512|768|1024)|X25519MLKEM768)\b",
    "edge-runtime": r"\bexport\s+const\s+runtime\s*=\s*['\"]edge['\"]",
}
SIGNALS = {kind: re.compile(pattern) for kind, pattern in SIGNALS.items()}
SYMMETRIC_GUIDANCE = {
    "secure-random": "This is random byte generation. Trace the consumer for any separate public-key operation.",
    "symmetric-hmac": "This is symmetric message authentication. Assess key strength and storage for the actual use.",
}


def read_text(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_BYTES:
        return None
    return path.read_text(encoding="utf-8")


def read_config(path, issues):
    try:
        contents = read_text(path)
        if contents is None:
            issues.append({"file": path.name, "issue": "Config exceeded scan limits or is a symlink."})
            return {}
        if path.suffix == ".toml":
            result = tomllib.loads(contents)
        else:
            if path.suffix == ".jsonc":
                contents = re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/',
                                  lambda match: match[0] if match[0].startswith('"') else " ", contents)
                contents = re.sub(r'"(?:\\.|[^"\\])*"|,(?=\s*[}\]])',
                                  lambda match: match[0] if match[0].startswith('"') else "", contents)
            result = json.loads(contents)
        if isinstance(result, dict):
            return result
    except (OSError, ValueError):
        pass
    issues.append({"file": path.name, "issue": "Could not parse config as an object."})
    return {}


def version_tuple(value):
    match = VERSION.fullmatch(value) if isinstance(value, str) else None
    return tuple(map(int, match.groups())) if match else None


def stable_version(value):
    return value if version_tuple(value) and "-" not in value else None


def pnpm_version(path, importer):
    contents = read_text(path) or ""
    inside_importers = False
    inside_project = False
    inside_jose = False
    for line in contents.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        entry = line.strip()
        if indent == 0:
            inside_importers = entry == "importers:"
        if not inside_importers:
            continue
        if indent == 2:
            inside_project = entry.removesuffix(":").strip("'\"") == importer
        if indent <= 4:
            inside_jose = False
        if inside_project and indent == 6:
            inside_jose = entry in {"jose:", "'jose':", '"jose":'}
        if inside_jose and indent == 8 and entry.startswith("version:"):
            return stable_version(entry.split(":", 1)[1].strip().strip("'\"").split("(", 1)[0])
    return None


def find_jose(app, root, manifest, root_manifest, issues):
    sections = [manifest.get(section) for section in ("dependencies", "devDependencies", "optionalDependencies")]
    required = next((section["jose"] for section in sections if isinstance(section, dict) and "jose" in section), None)
    if required is None:
        return None
    manager = manifest.get("packageManager", root_manifest.get("packageManager"))
    manager = manager.split("@", 1)[0] if isinstance(manager, str) else None
    if manager not in {None, "npm", "pnpm"}:
        return {"status": "unresolved", "reason": "Scan the lockfile with its package manager to resolve jose."}
    for directory in (app, *app.parents):
        if not directory.is_relative_to(root):
            break
        npm = directory / "package-lock.json"
        pnpm = directory / "pnpm-lock.yaml"
        if npm.is_file() and pnpm.is_file() and manager is None:
            return {"status": "unresolved", "reason": "Both npm and pnpm locks exist. Identify the build's package manager."}
        if pnpm.is_file() and manager != "npm":
            try:
                version = pnpm_version(pnpm, app.relative_to(directory).as_posix())
            except (OSError, ValueError):
                version = None
            return {"status": "locked" if version else "unresolved", "version": version, "file": pnpm.relative_to(root).as_posix()}
        if npm.is_file() and manager != "pnpm":
            packages = read_config(npm, issues).get("packages")
            if isinstance(packages, dict):
                for parent in (app, *app.parents):
                    if not parent.is_relative_to(directory):
                        break
                    entry = packages.get((parent / "node_modules/jose").relative_to(directory).as_posix())
                    if isinstance(entry, dict):
                        version = stable_version(entry.get("version"))
                        if version:
                            return {"status": "locked", "version": version, "file": npm.relative_to(root).as_posix()}
            return {"status": "unresolved", "file": npm.relative_to(root).as_posix()}
    return {"status": "declared" if stable_version(required) else "unresolved", "version": stable_version(required),
            "file": (app / "package.json").relative_to(root).as_posix()}


def node_checks(app, root, manifest, vercel, signals):
    checks = []
    for name in (".nvmrc", ".node-version"):
        path = app / name
        if not path.is_file():
            continue
        try:
            version = stable_version((read_text(path) or "").strip())
        except (OSError, ValueError):
            version = None
        if version:
            version_number = version_tuple(version)
            if version_number < (24, 0, 0):
                status = "needs-runtime-evidence"
                action = "Look up or probe ML-DSA Web Crypto in this pinned release before choosing a runtime."
            elif version_number < (24, 7, 0):
                status = "change-required"
                action = "Upgrade the local pin to a compatible maintained release with ML-DSA Web Crypto, introduced in Node 24.7.0, then run the JWT probe."
            else:
                status = "documented-support"
                action = "Run the JWT probe under this pinned version to verify the library and key format."
            checks.append({"component": "node-webcrypto", "scope": "local-pin", "file": path.relative_to(root).as_posix(),
                           "version": version, "status": status, "action": action, "source": NODE_DOCS})
    if vercel:
        engines = manifest.get("engines")
        requested = engines.get("node") if isinstance(engines, dict) else None
        if not isinstance(requested, str) or not VERSION_RANGE.fullmatch(requested):
            requested = None
        checks.append({"component": "vercel-runtime", "scope": "deployment", "requested_node": requested,
                       "status": "needs-deployment-evidence", "source": VERCEL_DOCS,
                       "action": "Identify the Edge runtime's support separately from Node for files selecting Edge."
                       if "edge-runtime" in signals else
                       "Read process.version inside the target Vercel Function and exercise its JWT verifier in preview."})
    return checks


def worker_checks(path, root, issues):
    config = read_config(path, issues)
    if not config:
        return []
    environments = config.get("env", {})
    targets = [("default", config)]
    if isinstance(environments, dict):
        targets.extend((name, details) for name, details in sorted(environments.items())
                       if isinstance(details, dict) and re.fullmatch(r"[\w-]{1,64}", name))
    checks = []
    for name, details in targets:
        flags = details.get("compatibility_flags", config.get("compatibility_flags", []))
        if not isinstance(flags, list):
            issues.append({"file": path.relative_to(root).as_posix(), "issue": "Invalid Worker compatibility flags."})
            continue
        has_flag = WORKERS_FLAG in flags
        checks.append({"component": "workers-webcrypto", "scope": name, "file": path.relative_to(root).as_posix(),
                       "status": "documented-support" if has_flag else "change-required", "source": WORKERS_DOCS,
                       "action": "Run the JWT verification probe in a Worker preview for this environment." if has_flag else
                       f"Add {WORKERS_FLAG} to the effective compatibility_flags for this environment, then test the verifier."})
    return checks


def collect_files(root, issues):
    files = set()
    findings = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        folder = Path(directory)
        dirs[:] = sorted(name for name in dirs if not name.startswith(".") and name not in EXCLUDED_DIRS
                         and not (folder / name).is_symlink())
        for name in sorted(names):
            path = folder / name
            if path.is_symlink():
                continue
            files.add(path)
            if name.startswith(".") or path.suffix not in SOURCE_EXTENSIONS:
                continue
            relative = path.relative_to(root).as_posix()
            try:
                contents = read_text(path)
            except (OSError, ValueError):
                contents = None
            if contents is None:
                issues.append({"file": relative, "issue": "Source exceeded scan limits or could not be read."})
                continue
            for match in JWT_ALLOWLIST.finditer(contents):
                findings.append({"signal": "jwt-algorithm-allowlist", "file": relative,
                                 "line": contents.count("\n", 0, match.start()) + 1,
                                 "algorithms": [literal[1:-1] for literal in JWT_ALGORITHMS.findall(match[1])]})
            for kind, pattern in SIGNALS.items():
                lines = {contents.count("\n", 0, match.start()) + 1 for match in pattern.finditer(contents)}
                for line in sorted(lines):
                    row = {"signal": kind, "file": relative, "line": line}
                    if kind in SYMMETRIC_GUIDANCE:
                        row["guidance"] = SYMMETRIC_GUIDANCE[kind]
                    findings.append(row)
    return files, sorted(findings, key=lambda row: (row["file"], row["line"], row["signal"]))


def scan(root):
    issues = []
    files, findings = collect_files(root, issues)
    configs = {"package.json", "vercel.json", "wrangler.toml", "wrangler.json", "wrangler.jsonc"}
    app_dirs = {path.parent for path in files if path.name in configs} | {root}
    root_manifest = read_config(root / "package.json", issues) if root / "package.json" in files else {}
    signals_by_app = {app: set() for app in app_dirs}
    for finding in findings:
        parent = (root / finding["file"]).parent
        app = next(folder for folder in (parent, *parent.parents) if folder in app_dirs)
        finding["app"] = app.relative_to(root).as_posix()
        signals_by_app[app].add(finding["signal"])

    apps = []
    for app in sorted(app_dirs):
        signals = signals_by_app[app]
        if not signals:
            continue
        manifest_path = app / "package.json"
        manifest = root_manifest if app == root else read_config(manifest_path, issues) if manifest_path in files else {}
        checks = []
        if "asymmetric-jwt" in signals or "pqc-algorithm" in signals or {"jwt-signer", "jwt-verifier"} & signals:
            jose = find_jose(app, root, manifest, root_manifest, issues)
            if jose:
                version = jose.get("version")
                update = version and jose["status"] == "locked" and version_tuple(version) < (6, 1, 0)
                checks.append({"component": "jose", "scope": "library", "dependency": jose, "source": JOSE_DOCS,
                               "status": "change-required" if update else "documented-support" if jose["status"] == "locked" else "version-unresolved",
                               "action": "Upgrade the locked jose release to a compatible maintained version at or above 6.1.0." if update else
                               "Confirm the exact installed release and exercise the real verifier with a synthetic JWT."})
            vercel = app / "vercel.json" in files
            checks.extend(node_checks(app, root, manifest, vercel, signals))
            worker_configs = sorted(path for path in files if path.parent == app and path.name in {"wrangler.toml", "wrangler.json", "wrangler.jsonc"})
            if len(worker_configs) == 1:
                checks.extend(worker_checks(worker_configs[0], root, issues))
            elif worker_configs:
                issues.append({"file": app.relative_to(root).as_posix(), "issue": "Multiple Wrangler configs. Identify the config selected by the deployment."})
            if "jwt-in-cookie-candidate" in signals:
                checks.append({"component": "jwt-transport", "scope": "application", "status": "trace-required", "source": RFC_9964,
                               "signature_chars": {"ML-DSA-44": 3227, "ML-DSA-65": 4412, "ML-DSA-87": 6170},
                               "action": "Trace whether this JWT is stored in a cookie, then measure a representative token and compare full cookie size with the actual client and intermediary limits."})
        apps.append({"path": app.relative_to(root).as_posix(), "checks": checks})
    return {"evidence": "local-source-and-config", "coverage": "JavaScript, TypeScript, shell; npm and pnpm workspace lockfiles",
            "findings": findings, "apps": apps, "scan_issues": issues}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Project or workspace directory to scan")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error("root must be an existing directory")
    print(json.dumps(scan(root), indent=2))


if __name__ == "__main__":
    main()
