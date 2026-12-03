"""Run bounded observations against an explicitly selected project path."""

import ipaddress
import json
import os
import re
import subprocess

from crypto_policy import ALGORITHM


TLS_GROUPS = ("X25519MLKEM768", "X25519", "P-256", "P-384")
TLS_NAMES = {"secp256r1": "P-256", "prime256v1": "P-256", "secp384r1": "P-384"}
TLS_GROUP_LINE = re.compile(r"^\s*(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):\s*([A-Za-z0-9._+-]+)(?:,.*)?\s*$", re.M)
CHECK_MAX_BYTES = 64_000


def parse_tls(output, exit_code):
    if exit_code or not re.search(r"^\s*Verification: OK\s*$", output, re.M):
        return {"certificate_verified": False, "diagnostic": "handshake-or-certificate-verification-failed"}
    if not re.search(r"^\s*Protocol version: TLSv1\.3\s*$", output, re.M):
        return {"certificate_verified": True, "diagnostic": "tls-1.3-not-observed"}
    groups = {TLS_NAMES.get(name.casefold(), name).casefold(): TLS_NAMES.get(name.casefold(), name)
              for name in TLS_GROUP_LINE.findall(output)}
    if len(groups) != 1:
        return {"certificate_verified": True, "protocol": "TLSv1.3", "diagnostic": "negotiated-group-unavailable"}
    return {"certificate_verified": True, "protocol": "TLSv1.3", "algorithm": next(iter(groups.values()))}


def observe_tls(asset, openssl, timeout):
    # One standard TLS handshake. The offered groups permit observing a classical negotiation.
    groups = ":".join(dict.fromkeys([*asset["required_algorithms"], *TLS_GROUPS]))
    try:
        ipaddress.IPv4Address(asset["host"])
    except ipaddress.AddressValueError:
        identity = ["-servername", asset["host"], "-verify_hostname", asset["host"]]
    else:
        identity = ["-verify_ip", asset["host"]]
    command = [openssl, "s_client", "-connect", asset["target"], *identity,
               "-verify_return_error", "-tls1_3", "-groups", groups, "-brief"]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {"certificate_verified": False, "diagnostic": "timeout"}
    except OSError:
        return {"certificate_verified": False, "diagnostic": "openssl-unavailable"}
    return parse_tls(result.stdout, result.returncode)


def run_check(asset, release, command, cwd, timeout):
    context = {"asset": asset["id"], "target": asset["target"], "environment": asset["environment"], "release": release}
    env = os.environ | {f"POST_AI_{key.upper()}": value for key, value in context.items()}
    try:
        result = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {"diagnostic": "timeout"}
    except OSError:
        return {"diagnostic": "check-unavailable"}
    if len(result.stdout) > CHECK_MAX_BYTES:
        return {"diagnostic": "check-output-too-large", "exit_code": result.returncode}
    try:
        payload = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        return {"diagnostic": "invalid-check-output", "exit_code": result.returncode}
    if not isinstance(payload, dict) or any(payload.get(key) != value for key, value in context.items()):
        return {"diagnostic": "check-context-mismatch", "exit_code": result.returncode}

    facts = {"exit_code": result.returncode}
    algorithm = payload.get("algorithm")
    if isinstance(algorithm, str) and ALGORITHM.fullmatch(algorithm):
        facts["algorithm"] = algorithm
    for field in ("valid_accepted", "invalid_rejected", "legacy_accepted"):
        if type(payload.get(field)) is bool:
            facts[field] = payload[field]
    if type(payload.get("transport_bytes")) is int and 1 <= payload["transport_bytes"] <= 100_000_000:
        facts["transport_bytes"] = payload["transport_bytes"]
    return facts
