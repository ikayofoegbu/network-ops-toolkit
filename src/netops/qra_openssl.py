"""Optional OpenSSL adapter for authenticated, bounded TLS observations."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# RFC 10024 and the IANA TLS Supported Groups registry.
HYBRID_GROUPS = {
    "SecP256r1MLKEM768": 4587,
    "X25519MLKEM768": 4588,
    "SecP384r1MLKEM1024": 4589,
}
DEFAULT_GROUP = "X25519MLKEM768"
CLASSICAL_GROUPS = {"X25519", "X448", "secp256r1", "secp384r1", "secp521r1", "prime256v1",
                    "P-256", "P-384", "P-521", "ffdhe2048", "ffdhe3072", "ffdhe4096",
                    "ffdhe6144", "ffdhe8192"}
_MAX_OUTPUT = 128 * 1024


def _lines(output: str, pattern: str) -> list[str]:
    return re.findall(pattern, output, re.MULTILINE | re.ASCII)


def _one(output: str, pattern: str) -> str | None:
    matches = _lines(output, pattern)
    return matches[0] if matches and len(set(matches)) == 1 else None


def _run(executable: Path, args: list[str], timeout: float, data: bytes = b"", *,
         diagnostics_only: bool = False) -> tuple[str, str]:
    # Use the executable's built-in provider configuration and ordinary CA lookup.
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith("OPENSSL_") and key.upper() != "SSLKEYLOGFILE"}
    env.update(OPENSSL_CONF=os.devnull, LC_ALL="C")

    def read_output(process: subprocess.Popen) -> bytes:
        stream = process.stderr if diagnostics_only else process.stdout
        output = stream.read(_MAX_OUTPUT + 1)
        if len(output) > _MAX_OUTPUT:
            process.kill()
        return output

    def write_input(process: subprocess.Popen) -> None:
        with process.stdin:
            try:
                process.stdin.write(data)
            except (BrokenPipeError, OSError):
                pass

    try:
        with subprocess.Popen(
            [str(executable), *args], stdin=subprocess.PIPE if data else subprocess.DEVNULL,
            stdout=subprocess.DEVNULL if diagnostics_only else subprocess.PIPE,
            stderr=subprocess.PIPE if diagnostics_only else subprocess.STDOUT, env=env, shell=False,
        ) as process, ThreadPoolExecutor(max_workers=2) as pool:
            reader = pool.submit(read_output, process)
            if data:
                pool.submit(write_input, process)
            try:
                exit_code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                return "timeout", ""
            raw = reader.result()
    except OSError:
        return "binary_error", ""
    if len(raw) > _MAX_OUTPUT:
        return "output_limit", ""
    return ("ok" if exit_code == 0 else "failed"), raw.decode("utf-8", errors="replace")


def _find_openssl() -> Path | None:
    directories = [item for item in os.get_exec_path()
                   if Path(item).is_absolute() and Path(item).resolve() != Path.cwd()]
    # Explicit paths avoid the implicit current-directory search on Windows.
    for directory in directories:
        name = "openssl.exe" if os.name == "nt" else "openssl"
        result = shutil.which(str(Path(directory) / name))
        if result:
            return Path(result).resolve()
    return None


def detect(timeout: float) -> tuple[Path | None, dict]:
    executable = _find_openssl()
    if executable is None:
        return None, {"status": "unavailable", "reason": "openssl_not_found", "groups": []}
    status, output = _run(executable, ["version"], timeout)
    version = _one(output, r"^(OpenSSL [A-Za-z0-9 .()_+:/,-]{1,150})\r?$")
    if status != "ok" or version is None:
        return None, {"status": "unavailable", "reason": "unsupported_executable", "groups": []}
    status, output = _run(executable, ["list", "-tls1_3", "-tls-groups"], timeout)
    listing = _one(output, r"^([A-Za-z0-9_-]+(?::[A-Za-z0-9_-]+)*)\r?$")
    groups = listing.split(":") if status == "ok" and listing else []
    help_status, help_text = _run(executable, ["s_client", "-help"], timeout)
    flags = {"-brief", "-tls1_3", "-groups", "-no_ign_eof", "-verify_return_error",
             "-verify_hostname", "-verify_ip", "-noservername", "-servername", "-no_ticket",
             "-no-CAfile", "-no-CApath", "-no-CAstore", "-verifyCAfile"}
    supported = help_status == "ok" and flags <= set(help_text.split())
    return executable, {"status": "available", "version": version, "groups": groups,
                        "group_listing": "available" if groups else "unavailable",
                        "hybrid_probe_options": "available" if supported else "unavailable"}


def certificate_algorithms(executable: Path, der: bytes, timeout: float) -> dict:
    status, output = _run(executable, ["x509", "-inform", "DER", "-noout", "-text"], timeout, der)
    if status != "ok":
        return {"status": "unavailable", "reason": status}
    key = _one(output, r"^ +Public Key Algorithm: ([A-Za-z0-9_.-]+)\r?$")
    signature = _one(output, r"^ +Signature Algorithm: ([A-Za-z0-9_.-]+)\r?$")
    bits = _one(output, r"^ +Public-Key: \(([0-9]+) bit\)\r?$")
    curve = _one(output, r"^ +ASN1 OID: ([A-Za-z0-9_.-]+)\r?$")
    return {"status": "observed" if key and signature else "partial", "public_key_algorithm": key,
            "certificate_signature_algorithm": signature, "public_key_bits": int(bits) if bits else None,
            "named_curve": curve}


def parse_handshake(status: str, output: str, offered: list[str]) -> dict:
    verify = _one(output, r"^verify error:num=([0-9]+):[^\r\n]*\r?$")
    evidence = {"offered_groups": offered, "negotiated_group": None, "certificate_verified": None}
    if status != "ok":
        evidence.update(status="failed", reason="certificate_verification_failed" if verify else status)
        if verify:
            evidence.update(certificate_verified=False, verify_code=int(verify))
        return evidence
    protocol = _one(output, r"^Protocol version: (TLSv[0-9.]+)\r?$")
    cipher = _one(output, r"^Ciphersuite: ([A-Z0-9_-]+)\r?$")
    if (verify or protocol != "TLSv1.3" or not cipher or
            not re.search(r"^CONNECTION ESTABLISHED\r?$", output, re.MULTILINE) or
            _one(output, r"^Verification: ([^\r\n]+)\r?$") != "OK"):
        evidence.update(status="inconclusive", reason="authenticated_handshake_unconfirmed")
        return evidence
    groups = _lines(output, r"^Negotiated TLS1.3 group: ([A-Za-z0-9_-]+)\r?$")
    temporary = _lines(output, r"^(?:Peer|Server) Temp Key: ([A-Za-z0-9_-]+), [0-9]+ bits\r?$")
    names = set(groups + temporary)
    group = names.pop() if len(names) == 1 else None
    evidence.update(protocol=protocol, cipher=cipher, certificate_verified=True,
                    handshake_signature=_one(output, r"^Signature type: ([A-Za-z0-9_-]+)\r?$"))
    if group not in offered:
        evidence.update(status="inconclusive", reason="negotiated_group_unconfirmed", negotiated_group=group)
    elif group in HYBRID_GROUPS and group in groups:
        evidence.update(status="hybrid_verified", negotiated_group=group, group_id=HYBRID_GROUPS[group])
    elif group in CLASSICAL_GROUPS:
        evidence.update(status="classical_observed", negotiated_group=group)
    else:
        evidence.update(status="inconclusive", reason="unrecognized_group_evidence", negotiated_group=group)
    return evidence


def handshake(executable: Path, address: str, port: int, scope: int, identity: str,
              offered: list[str], timeout: float, ca_file: Path | None) -> dict:
    endpoint = ipaddress.ip_address(address)
    numeric = str(endpoint)
    if endpoint.version == 6:
        if scope:
            numeric = f"{numeric.split('%', 1)[0]}%{scope}"
        numeric = f"[{numeric}]"
    args = ["s_client", "-connect", f"{numeric}:{port}", "-tls1_3", "-groups", ":".join(offered),
            "-brief", "-no_ign_eof", "-verify_return_error", "-no_ticket"]
    try:
        identity_ip = ipaddress.ip_address(identity)
    except ValueError:
        args.extend(["-servername", identity, "-verify_hostname", identity])
    else:
        args.extend(["-noservername", "-verify_ip", str(identity_ip).split("%", 1)[0]])
    if ca_file is not None:
        args.extend(["-no-CAfile", "-no-CApath", "-no-CAstore", "-verifyCAfile", str(ca_file)])
    status, output = _run(executable, args, timeout, diagnostics_only=True)
    return parse_handshake(status, output, offered)
