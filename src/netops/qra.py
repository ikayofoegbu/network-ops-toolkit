"""Quantum readiness evidence for explicitly selected direct TLS services."""

from __future__ import annotations

import hashlib
import json
import ssl
from datetime import datetime, timezone
from pathlib import Path

from . import qra_openssl
from .diagnostics import probe, validate_target

_INVENTORY_LIMIT = 64 * 1024
_METADATA = {"asset_id", "owner", "termination_point", "authorization_reference",
             "dependencies", "sensitivity", "criticality", "confidentiality_lifetime", "vendor_build"}


def load_inventory(path: Path) -> list[dict]:
    with path.open("rb") as manifest:
        data = manifest.read(_INVENTORY_LIMIT + 1)
    if len(data) > _INVENTORY_LIMIT:
        raise ValueError("inventory exceeds 64 KiB")
    try:
        document = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise ValueError("inventory must be valid JSON") from exc
    if (not isinstance(document, dict) or set(document) != {"schema_version", "endpoints"}
            or type(document["schema_version"]) is not int or document["schema_version"] != 1
            or not isinstance(document["endpoints"], list) or len(document["endpoints"]) > 100):
        raise ValueError("inventory must contain schema_version 1 and up to 100 endpoints")
    records = []
    seen = set()
    for item in document["endpoints"]:
        if (not isinstance(item, dict) or set(item) - _METADATA - {"host", "port"}
                or not isinstance(item.get("host"), str)):
            raise ValueError("inventory endpoint fields are invalid")
        validate_target(item["host"], item.get("port"), 2.0)
        identity = item["host"].rstrip(".").lower(), item["port"]
        if identity in seen:
            raise ValueError("inventory contains a duplicate endpoint")
        seen.add(identity)
        if any(not isinstance(item[key], str) or not 1 <= len(item[key]) <= 512
               or not item[key].isprintable() for key in item.keys() & _METADATA):
            raise ValueError("inventory metadata must contain 1–512 printable characters")
        records.append({**item, "source": "operator_supplied"})
    return records


def new_report(inventory: list[dict]) -> dict:
    return {
        "report_type": "quantum_readiness",
        "schema_version": 1,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "inventory": inventory,
        "connectivity": None,
        "capabilities": {"openssl": {"status": "not_tested"}},
        "observations": [],
        "findings": [],
        "limitations": [
            "Direct TLS evidence covers the tested address, identity and client profile.",
            "Upstream TLS, other protocols, stored data and private keys are outside scope.",
            "Inventory metadata is operator-supplied. No fleet-wide readiness or compliance assessment is made.",
        ],
    }


def _capture(secured: ssl.SSLSocket, sockaddr: tuple) -> dict:
    der = secured.getpeercert(binary_form=True)
    details = secured.getpeercert() or {}
    return {
        "address": sockaddr[0],
        "scope_id": sockaddr[3] if len(sockaddr) == 4 else 0,
        "tls_identity": secured.server_hostname,
        "protocol": secured.version(),
        "cipher": (secured.cipher() or (None,))[0],
        "certificate_verified": True,
        "leaf": {
            "sha256_der": hashlib.sha256(der).hexdigest() if der else None,
            "not_before": details.get("notBefore"),
            "not_after": details.get("notAfter"),
        },
        "certificate_coverage": "verified_leaf",
        "negotiated_group": None,
        "der": der,
        **_chains(secured),
    }


def _chains(secured: ssl.SSLSocket) -> dict:
    evidence = {}
    for key, method in (("presented_chain", "get_unverified_chain"),
                        ("verified_path", "get_verified_chain")):
        get_chain = getattr(secured, method, None)
        if get_chain is not None:
            evidence[key] = [hashlib.sha256(der).hexdigest() for der in get_chain() or []]
    return evidence


def _finding(observation: dict, code: str, action: str, confidence: str = "observed") -> dict:
    return {"rule_id": code, "observation_ids": [observation["id"]],
            "confidence": confidence, "action": action}


def _findings(observation: dict) -> list[dict]:
    status = observation["status"]
    if status == "hybrid_verified":
        return [_finding(observation, "hybrid_verified",
                         "Record the tested TLS termination point and assess authentication and upstream hops separately.")]
    if status == "classical_observed":
        action = "Prioritize a hybrid pilot where the service carries long-lived confidential data."
        if observation["mode"] == "comparison":
            action = "A hybrid group was offered. Review the tested TLS policy and prioritize long-lived confidential traffic."
        return [_finding(observation, "classical_key_exchange", action)]
    if status in {"failed", "inconclusive", "not_tested"}:
        return [_finding(observation, "hybrid_evidence_incomplete",
                         "Review the recorded capability or handshake reason and repeat under a controlled profile.",
                         "limited")]
    leaf = observation.get("leaf", {})
    algorithm = leaf.get("algorithms", {}).get("public_key_algorithm")
    if algorithm in {"rsaEncryption", "rsassaPss", "id-ecPublicKey", "ED25519", "ED448", "dsaEncryption"}:
        return [_finding(observation, "classical_certificate_key",
                         "Inventory issuing CA, trust stores and client dependencies before changing certificate authentication.")]
    return []


def assess(host: str, port: int, timeout: float, inventory: list[dict], *,
           use_openssl: bool = False, hybrid_group: str | None = None,
           hybrid_only: bool = False, ca_file: Path | None = None) -> dict:
    validate_target(host, port, timeout)
    if hybrid_group is not None and hybrid_group not in qra_openssl.HYBRID_GROUPS:
        raise ValueError("unsupported standardized hybrid group")
    result = new_report(inventory)
    baseline = []
    context = ssl.create_default_context(cafile=str(ca_file)) if ca_file else None
    result["connectivity"] = probe(
        host, port, timeout, tls=True, tls_context=context,
        _tls_observer=lambda secured, sockaddr: baseline.append(_capture(secured, sockaddr)),
    )
    capability = result["capabilities"]["openssl"]
    executable = None
    if use_openssl or hybrid_group:
        executable, capability = qra_openssl.detect(timeout)
        result["capabilities"]["openssl"] = capability
    trust = "explicit_ca_file" if ca_file else "backend_default"
    identity = host.rstrip(".")
    observations = result["observations"]
    for record in baseline:
        der = record.pop("der")
        algorithms = {"status": "not_tested"}
        if executable and der:
            algorithms = qra_openssl.certificate_algorithms(executable, der, timeout)
        record["leaf"]["algorithms"] = algorithms
        record.update(mode="baseline", backend="python_ssl", backend_version=ssl.OPENSSL_VERSION,
                      trust_source=trust, status="authenticated")
        observations.append(record)
        if not hybrid_group:
            continue
        available = {name.lower() for name in capability["groups"]}
        profiles = [("comparison", [hybrid_group, "X25519"])]
        if hybrid_only:
            profiles.append(("hybrid_only", [hybrid_group]))
        for mode, groups in profiles:
            evidence = {"status": "not_tested", "reason": "local_tls_groups_unavailable",
                        "offered_groups": groups, "certificate_verified": None, "negotiated_group": None}
            if executable and capability.get("hybrid_probe_options") != "available":
                evidence["reason"] = "local_cli_options_unavailable"
            elif executable and all(group.lower() in available for group in groups):
                evidence = qra_openssl.handshake(executable, record["address"], port,
                                                 record["scope_id"], identity, groups, timeout, ca_file)
            evidence.update(address=record["address"], scope_id=record["scope_id"], tls_identity=identity,
                            mode=mode, backend="openssl_cli", backend_version=capability.get("version"),
                            trust_source=trust)
            observations.append(evidence)
    if hybrid_group and not baseline:
        result["limitations"].append("Hybrid probes require an authenticated baseline on the address.")
        result["findings"].append({
            "rule_id": "no_authenticated_baseline", "observation_ids": [], "confidence": "limited",
            "connectivity_section": "tls", "action": "Resolve the recorded DNS, TCP or TLS trust failure before retesting.",
        })
    if hybrid_group:
        result["limitations"].append("OpenSSL brief handshake output does not identify the leaf fingerprint for follow-up sessions.")
    for number, observation in enumerate(observations, 1):
        observation["id"] = f"tls-{number}"
        result["findings"].extend(_findings(observation))
    return result


def format_text(report: dict) -> str:
    lines = ["NETWORK OPS TOOLKIT — QUANTUM READINESS ASSESSMENT"]
    connectivity = report["connectivity"]
    if connectivity:
        target = connectivity["target"]
        lines.append(f"Target: {target['host']}:{target['port']}")
        lines.append(f"DNS: {connectivity['dns']['status']} | TCP: {connectivity['tcp']['status']} | TLS: {connectivity['tls']['status']}")
    lines.append(f"Operator inventory entries: {len(report['inventory'])}")
    for observation in report["observations"]:
        group = observation.get("negotiated_group") or observation.get("reason") or "group not captured"
        lines.append(f"{observation['id']} {observation['address']} {observation['mode']}: {observation['status']} ({group})")
        leaf = observation.get("leaf")
        if leaf:
            algorithms = leaf["algorithms"]
            lines.append(f"  Leaf key: {algorithms.get('public_key_algorithm') or 'unavailable'} | "
                         f"Certificate signature: {algorithms.get('certificate_signature_algorithm') or 'unavailable'}")
    for finding in report["findings"]:
        lines.append(f"{finding['rule_id']}: {finding['action']}")
    lines.extend(report["limitations"])
    return "\n".join(lines)
