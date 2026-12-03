"""Policy validation and evidence decisions for Post-AI."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re


SCHEMA = 1
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}")
TARGET_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,259}")
HOSTNAME = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
ALGORITHM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
KINDS = {"tls-key-agreement", "tls-authentication", "jwt-signing", "artifact-signing", "data-key-wrapping"}
PRIORITIES = {"critical": 0, "high": 1, "normal": 2}
TLS_DOC = "https://docs.openssl.org/3.5/man1/openssl-s_client/"
NIST_DOC = "https://csrc.nist.gov/pubs/ir/8547/final"
JOSE_DOC = "https://www.rfc-editor.org/rfc/rfc9964.html#section-5"
SIGNATURE_CHARS = {"ML-DSA-44": 3227, "ML-DSA-65": 4412, "ML-DSA-87": 6170}


class InputError(ValueError):
    """Invalid or incomplete CLI input."""


def require(condition, message):
    if not condition:
        raise InputError(message)


def identifier(value, field, pattern=IDENTIFIER):
    require(isinstance(value, str) and bool(pattern.fullmatch(value)), f"Invalid {field}.")
    return value


def integer(value, field, minimum, maximum):
    require(type(value) is int and minimum <= value <= maximum, f"Invalid {field}.")
    return value


def boolean(value, field):
    require(type(value) is bool, f"{field} must be a boolean.")
    return value


def algorithms(values, field, required=False):
    require(isinstance(values, list) and (values or not required), f"{field} must be a list of algorithms.")
    require(all(isinstance(item, str) and ALGORITHM.fullmatch(item) for item in values), f"Invalid algorithm in {field}.")
    require(len({item.casefold() for item in values}) == len(values), f"Duplicate algorithm in {field}.")
    return values


def timestamp(value):
    require(isinstance(value, str), "Invalid observation timestamp.")
    try:
        result = datetime.fromisoformat(value)
    except ValueError as error:
        raise InputError("Invalid observation timestamp.") from error
    require(result.tzinfo is not None, "Observation timestamp requires a timezone.")
    return result.astimezone(timezone.utc)


def digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def versioned(value):
    require(isinstance(value, dict) and type(value.get("schema_version")) is int and value["schema_version"] == SCHEMA,
            "Expected schema_version 1.")
    return value


def load_policy(value):
    versioned(value)
    project = identifier(value.get("project"), "project")
    max_age = integer(value.get("max_evidence_age_hours", 24), "max_evidence_age_hours", 1, 8760)
    require(isinstance(value.get("assets"), list) and value["assets"], "Policy must contain at least one asset.")
    assets = {}
    for raw in value["assets"]:
        require(isinstance(raw, dict), "Each asset must be an object.")
        asset_id = identifier(raw.get("id"), "asset id")
        require(asset_id not in assets, f"Duplicate asset id {asset_id}.")
        kind = raw.get("kind")
        require(isinstance(kind, str) and kind in KINDS, f"Unsupported asset kind for {asset_id}.")
        priority = raw.get("priority", "normal")
        require(isinstance(priority, str) and priority in PRIORITIES, f"Invalid priority for {asset_id}.")
        default_method = "tls-handshake" if kind == "tls-key-agreement" else "project-check"
        method = raw.get("method", default_method)
        require(method == "project-check" or (method == "tls-handshake" and kind == "tls-key-agreement"),
                f"Unsupported evidence method for {asset_id}.")
        purpose = raw.get("purpose")
        require(isinstance(purpose, str) and bool(purpose.strip()) and len(purpose) <= 300,
                f"Provide a short purpose for {asset_id}.")
        asset = {
            "id": asset_id, "kind": kind, "method": method, "purpose": purpose.strip(), "priority": priority,
            "owner": identifier(raw.get("owner"), "owner"),
            "environment": identifier(raw.get("environment"), "environment"),
            "current_algorithms": algorithms(raw.get("current_algorithms", []), "current_algorithms"),
            "required_algorithms": algorithms(raw.get("required_algorithms"), "required_algorithms", required=True),
            "enforce": boolean(raw.get("enforce", False), "enforce"),
        }
        if method == "tls-handshake":
            host = raw.get("host")
            require(isinstance(host, str) and len(host) <= 253 and HOSTNAME.fullmatch(host), f"Invalid TLS host for {asset_id}.")
            port = integer(raw.get("port", 443), "port", 1, 65535)
            asset.update(host=host.lower(), port=port, target=f"{host.lower()}:{port}")
        else:
            asset["target"] = identifier(raw.get("target"), "target", TARGET_IDENTIFIER)
        if "max_transport_bytes" in raw:
            require(kind == "jwt-signing", "max_transport_bytes applies to JWT signing.")
            asset["max_transport_bytes"] = integer(raw["max_transport_bytes"], "max_transport_bytes", 1, 1_000_000)
        if "require_legacy" in raw:
            require(kind == "jwt-signing", "require_legacy applies to JWT signing.")
            asset["require_legacy"] = boolean(raw["require_legacy"], "require_legacy")
        assets[asset_id] = asset
    return {"project": project, "max_evidence_age_hours": max_age, "assets": assets}


def asset_digest(policy, asset):
    return digest({"project": policy["project"], "asset": asset})


def make_evidence(policy, asset, release, facts, now):
    return {"schema_version": SCHEMA, "project": policy["project"], "asset": asset["id"],
            "target": asset["target"], "environment": asset["environment"], "method": asset["method"],
            "release": release, "asset_digest": asset_digest(policy, asset), "observed_at": now.isoformat(),
            "facts": facts}


def load_evidence(value):
    versioned(value)
    for field in ("project", "asset", "environment", "method", "release"):
        identifier(value.get(field), field)
    identifier(value.get("target"), "target", TARGET_IDENTIFIER)
    checksum = value.get("asset_digest")
    require(isinstance(checksum, str) and bool(re.fullmatch(r"[0-9a-f]{64}", checksum)), "Invalid asset digest.")
    timestamp(value.get("observed_at"))
    require(isinstance(value.get("facts"), dict), "Evidence facts must be an object.")
    return value


def allowed_algorithm(asset, algorithm):
    return isinstance(algorithm, str) and algorithm.casefold() in {name.casefold() for name in asset["required_algorithms"]}


def decide(asset, facts):
    if asset["method"] == "tls-handshake":
        if facts.get("certificate_verified") is not True or facts.get("protocol") != "TLSv1.3":
            return "unknown", "A certificate-verified TLS 1.3 handshake was not observed."
        if not isinstance(facts.get("algorithm"), str) or not ALGORITHM.fullmatch(facts["algorithm"]):
            return "unknown", "The negotiated group was unavailable."
        if not allowed_algorithm(asset, facts["algorithm"]):
            return "blocked", "The negotiated group does not meet the policy."
        return "verified", "The tested connection negotiated a required group."

    controls = ("valid_accepted", "invalid_rejected", "legacy_accepted") if asset.get("require_legacy") else ("valid_accepted", "invalid_rejected")
    if not all(type(facts.get(control)) is bool for control in controls) or type(facts.get("exit_code")) is not int:
        return "unknown", "The project check did not return all required control results."
    if facts["exit_code"] != 0 or not all(facts[control] for control in controls):
        return "blocked", "The project check or a required control failed."
    if not allowed_algorithm(asset, facts.get("algorithm")):
        return "blocked", "The tested algorithm does not meet the policy."
    if "max_transport_bytes" in asset:
        size = facts.get("transport_bytes")
        if type(size) is not int or size < 1:
            return "unknown", "The transport size was not measured."
        if size > asset["max_transport_bytes"]:
            return "blocked", "The measured transport exceeds its byte budget."
    return "verified", "The project check passed for the required algorithm and controls."


def assess_asset(policy, asset, release, evidence, now):
    scope = {"project": policy["project"], "target": asset["target"], "environment": asset["environment"],
             "method": asset["method"], "release": release, "asset_digest": asset_digest(policy, asset)}
    relevant = [item for item in evidence if item["project"] == policy["project"] and item["asset"] == asset["id"]]
    matching = [item for item in relevant if all(item[key] == value for key, value in scope.items())]
    if not matching:
        status = "stale" if relevant else "unknown"
        return {"status": status, "reason": "Evidence is scoped to a different release, target, or policy."
                if relevant else "No evidence for this asset."}
    latest_time = max(timestamp(item["observed_at"]) for item in matching)
    latest = [item for item in matching if timestamp(item["observed_at"]) == latest_time]
    if len({digest(item["facts"]) for item in latest}) > 1:
        return {"status": "unknown", "reason": "Conflicting observations at the same timestamp."}
    if latest_time > now:
        return {"status": "unknown", "reason": "The latest observation is dated in the future."}
    if now - latest_time > timedelta(hours=policy["max_evidence_age_hours"]):
        return {"status": "stale", "reason": "The latest matching observation has expired."}
    facts = latest[0]["facts"]
    status, reason = decide(asset, facts)
    result = {"status": status, "reason": reason, "observed_at": latest_time.isoformat(), "method": asset["method"]}
    algorithm = facts.get("algorithm")
    if isinstance(algorithm, str) and ALGORITHM.fullmatch(algorithm):
        result["observed_algorithm"] = algorithm
    if type(facts.get("transport_bytes")) is int and facts["transport_bytes"] > 0:
        result["transport_bytes"] = facts["transport_bytes"]
    return result


def results(policy, release, evidence, now):
    assets = sorted(policy["assets"].values(), key=lambda asset: (PRIORITIES[asset["priority"]], asset["id"]))
    return [{**asset, **assess_asset(policy, asset, release, evidence, now)} for asset in assets]


def cyclonedx(policy):
    project_ref = f"post-ai-project:{policy['project']}"
    components = []
    for asset in policy["assets"].values():
        for algorithm in asset["current_algorithms"]:
            component_ref = digest([policy["project"], asset["id"], algorithm.casefold()])
            properties = [{"name": f"post-ai:{key}", "value": value} for key, value in {
                "asset": asset["id"], "kind": asset["kind"], "environment": asset["environment"],
                "owner": asset["owner"], "evidence": "policy-declaration",
            }.items()]
            components.append({"type": "cryptographic-asset", "name": algorithm, "bom-ref": f"post-ai-algorithm:{component_ref}",
                               "cryptoProperties": {"assetType": "algorithm"}, "properties": properties})
    return {"$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX",
            "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": policy["project"], "bom-ref": project_ref}},
            "components": components, "dependencies": [{"ref": project_ref, "dependsOn": [item["bom-ref"] for item in components]}]}


def migration(asset):
    if asset["kind"] == "tls-key-agreement":
        return ["Resolve the configuration owner for this hop and the supported groups at both peers.",
                "Stage an approved hybrid group on compatible peers and measure handshake failures and compatibility.",
                "Observe the exact hop after deployment; verify certificate authentication separately."], [TLS_DOC, NIST_DOC]
    if asset["kind"] == "jwt-signing":
        return ["Resolve the JOSE library, runtime, key format, every verifier, and the effective transport budget.",
                "Prepare verifier support and separate key IDs before switching the signer. Bind issuer, audience, key, and algorithm to the existing policy.",
                "Exercise new and modified tokens, check the transport budget, and verify any explicitly approved legacy overlap before retiring the old key."], [JOSE_DOC, NIST_DOC]
    return ["Identify every consumer, provider, and existing key or ciphertext that must remain usable.",
            "Select an interoperable supported replacement and define the key rotation and transition sequence.",
            "Verify the exact consumer path with a project check and record prerequisites still owned by a provider."], [NIST_DOC]
