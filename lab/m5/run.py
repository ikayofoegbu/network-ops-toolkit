"""Run the M5 TLS migration lab exclusively on IPv4 loopback."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import queue
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from threading import Thread

ROOT = Path(__file__).resolve().parents[2]
CIPHER = "TLS_AES_128_GCM_SHA256"
CLASSICAL = "X25519"
HYBRID = "X25519MLKEM768"
STAGES = (
    ("classical_baseline", "classical", CLASSICAL, ("classical_observed", "failed")),
    ("dual_rollout", "dual", f"{HYBRID}:{CLASSICAL}", ("hybrid_verified", "hybrid_verified")),
    ("hybrid_enforcement", "hybrid", HYBRID, ("hybrid_verified", "hybrid_verified")),
    ("classical_rollback", "classical", CLASSICAL, ("classical_observed", "failed")),
)


def lab_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("OPENSSL_", "GO"))
           and key.upper() not in {"SSLKEYLOGFILE", "SSL_CERT_DIR", "SSL_CERT_FILE"}}
    env.update(OPENSSL_CONF=os.devnull, LC_ALL="C", GOTOOLCHAIN="local", GOPROXY="off",
               CGO_ENABLED="0", PYTHONPATH=str(ROOT / "src"))
    return env


def run(command: list[str], env: dict[str, str], timeout: int = 20) -> str:
    result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(command[0]).name} failed: {result.stderr.strip()[:1000]}")
    return result.stdout


def certificates(work: Path, openssl: str, env: dict[str, str]) -> tuple[Path, Path, Path]:
    ca, cert, key = (work / name for name in ("ca.pem", "leaf.pem", "leaf.key"))
    ca_key, csr, ext = (work / name for name in ("ca.key", "leaf.csr", "leaf.ext"))
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"
                   "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n",
                   encoding="ascii")
    run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-noenc", "-days", "2", "-subj", "/CN=NetOps disposable M5 CA",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
         "-keyout", str(ca_key), "-out", str(ca)], env)
    run([openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-noenc", "-subj", "/CN=NetOps disposable M5 leaf", "-keyout", str(key), "-out", str(csr)], env)
    run([openssl, "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
         "-CAcreateserial", "-days", "2", "-sha256", "-extfile", str(ext), "-out", str(cert)], env)
    return ca, cert, key


@contextmanager
def listener(command: list[str], env: dict[str, str], ready: str, *, capture: bool = False):
    events = queue.Queue(maxsize=32)

    def collect(stream):
        for line in stream:
            match = re.fullmatch(ready, line.strip())
            if match:
                events.put(int(match[1]))
            elif capture and line.startswith("{"):
                events.put(json.loads(line))

    with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, bufsize=1) as process:
        reader = Thread(target=collect, args=(process.stdout,), daemon=True)
        reader.start()
        try:
            yield events.get(timeout=8), events
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            reader.join(timeout=3)


def qra_and_server_evidence(binary: str, profile: str, expected: tuple,
                            ca: Path, cert: Path, key: Path, env: dict[str, str]) -> dict:
    command = [binary, "server", profile, str(cert), str(key)]
    with listener(command, env, r'\{"ready":"127\.0\.0\.1:([0-9]+)"\}', capture=True) as (port, events):
        report = json.loads(run([sys.executable, "-m", "netops", "qra", "--host", "127.0.0.1",
                                 "--port", str(port), "--ca-file", str(ca), "--hybrid",
                                 "--hybrid-only", "--json"], env))
        observations = report["observations"]
        statuses = tuple(item["status"] for item in observations[1:])
        if len(observations) != 3 or observations[0]["status"] != "authenticated" or statuses != expected:
            raise RuntimeError(f"Unexpected QRA result for {profile}: {statuses}")
        peers = [events.get(timeout=5) for _ in observations]
    for item, peer in zip(observations, peers):
        group = item.get("negotiated_group")
        if group and (not peer["ok"] or peer["group"] != group or peer["cipher"] != item["cipher"]):
            raise RuntimeError(f"Toolkit and Go server disagree for {profile}/{item['mode']}")
        if peer["resumed"] or peer["ok"] != (item["status"] != "failed"):
            raise RuntimeError(f"Unexpected Go server outcome for {profile}/{item['mode']}")
    return {"qra": report, "go_server_connections_in_qra_order": peers}


def summarize(records: list[dict], profile: str, allowed: bool, samples: int) -> dict:
    group = CLASSICAL if profile == "classical" else HYBRID
    measured = [item for item in records if item["profile"] == profile and not item.get("warmup")]
    successes = [item for item in measured if item["ok"]]
    if len(measured) != samples or len(successes) != (samples if allowed else 0):
        raise RuntimeError(f"Unexpected interoperability outcome for {profile}")
    if any(item["group"] != group or item["cipher"] != CIPHER or item["resumed"] for item in successes):
        raise RuntimeError(f"Unexpected negotiated parameters for {profile}")
    result = {"attempts": samples, "failed": samples - len(successes),
              "failure_rate": (samples - len(successes)) / samples}
    if successes:
        nanos = sorted(item["elapsed_ns"] for item in successes)
        result.update(group=group, cipher=CIPHER,
                      p50_ms=round(statistics.median(nanos) / 1e6, 6),
                      p95_ms=round(nanos[math.ceil(0.95 * len(nanos)) - 1] / 1e6, 6),
                      client_tls_bytes_p50=statistics.median(item["sent_tls_bytes"] for item in successes),
                      server_tls_bytes_p50=statistics.median(item["received_tls_bytes"] for item in successes),
                      hello_retry_requests=sum(item["hello_retry_request"] for item in successes))
    else:
        result["observed_errors"] = sorted({item["error"] for item in measured})
    return result


def benchmark(binary: str, openssl: str, profile: str, groups: str, ca: Path, cert: Path,
              key: Path, samples: int, warmups: int, env: dict[str, str]) -> tuple[dict, list]:
    command = [openssl, "s_server", "-accept", "127.0.0.1:0", "-cert", str(cert), "-key", str(key),
               "-tls1_3", "-groups", groups, "-ciphersuites", CIPHER, "-num_tickets", "0", "-www"]
    with listener(command, env, r"ACCEPT 127\.0\.0\.1:([0-9]+)") as (port, _):
        output = run([binary, "client", str(port), str(ca), str(samples), str(warmups)], env, 90)
    records = [json.loads(line) for line in output.splitlines()]
    return {
        "classical_client": summarize(records, "classical", profile != "hybrid", samples),
        "hybrid_client": summarize(records, "hybrid", profile != "classical", samples),
    }, records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go", help="Go 1.26 or newer compiler")
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--warmups", type=int, default=5)
    parser.add_argument("--out", type=Path, required=True, help="write a JSON lab report to a new file")
    parser.add_argument("--raw-out", type=Path, help="optionally write per-attempt data to a new JSON file")
    args = parser.parse_args()
    if not 1 <= args.samples <= 500 or not 0 <= args.warmups <= 50:
        parser.error("use 1–500 samples and 0–50 warmups per client profile")
    if args.out.exists() or (args.raw_out and (args.raw_out.exists() or args.raw_out.resolve() == args.out.resolve())):
        parser.error("output paths must be new and distinct")
    go, openssl = shutil.which(args.go), shutil.which("openssl")
    if not go or not openssl:
        parser.error("the lab requires a Go compiler and a PQ-capable OpenSSL executable")
    env = lab_env()
    with tempfile.TemporaryDirectory(prefix="netops-m5-") as folder:
        work = Path(folder)
        binary = str(work / ("peer.exe" if os.name == "nt" else "peer"))
        run([go, "build", "-trimpath", "-o", binary, str(Path(__file__).with_name("peer.go"))], env, 120)
        ca, cert, key = certificates(work, openssl, env)
        report = {
            "report_type": "hybrid_tls_migration_lab", "schema_version": 1,
            "platform": f"{platform.system()} {platform.machine()}",
            "go": run([binary, "version"], env).strip(), "openssl": run([openssl, "version"], env).strip(),
            "python": platform.python_version(),
            "warmups_per_client_profile": args.warmups, "samples_per_client_profile": args.samples,
            "benchmark_stack": "Go client to OpenSSL server on 127.0.0.1; TLS 1.3; TCP connect excluded",
            "byte_scope": "TLS bytes transferred by the client during Handshake; TCP/IP and close excluded",
            "stages": {},
        }
        all_records = {}
        for stage, profile, groups, expected in STAGES:
            evidence = qra_and_server_evidence(binary, profile, expected, ca, cert, key, env)
            evidence["go_client_to_openssl"], all_records[stage] = benchmark(
                binary, openssl, profile, groups, ca, cert, key, args.samples, args.warmups, env,
            )
            report["stages"][stage] = evidence
            print(f"{stage}: toolkit/Go agreement and interoperability checks passed", flush=True)
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    if args.raw_out:
        with args.raw_out.open("x", encoding="utf-8") as output:
            json.dump(all_records, output, indent=2)
            output.write("\n")


if __name__ == "__main__":
    main()
