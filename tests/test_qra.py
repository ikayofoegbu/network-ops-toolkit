import io
import json
import os
import queue
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from netops import qra, qra_openssl
from netops.cli import main
from test_tls_loopback import FIXTURES, local_server

AUTHENTICATED = (
    "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\n"
    "Ciphersuite: TLS_AES_256_GCM_SHA384\nVerification: OK\n"
)
HYBRID = qra_openssl.DEFAULT_GROUP


class QRAReportTests(unittest.TestCase):
    def test_offline_inventory_does_not_resolve(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.json"
            path.write_text(json.dumps({"schema_version": 1, "endpoints": [
                {"host": "service.example", "port": 443, "owner": "Infrastructure"},
            ]}), encoding="utf-8")
            output = io.StringIO()
            with patch("netops.diagnostics.socket.getaddrinfo") as resolve, redirect_stdout(output):
                self.assertEqual(main(["qra", "--inventory", str(path), "--json"]), 0)
            resolve.assert_not_called()
        report = json.loads(output.getvalue())
        self.assertIsNone(report["connectivity"])
        self.assertEqual(report["inventory"][0]["source"], "operator_supplied")

    def test_inventory_rejects_duplicate_and_control_characters(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.json"
            for endpoints in ([{"host": "localhost", "port": 443}, {"host": "LOCALHOST.", "port": 443}],
                              [{"host": "localhost", "port": 443, "owner": "team\x1b"}]):
                path.write_text(json.dumps({"schema_version": 1, "endpoints": endpoints}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    qra.load_inventory(path)

    def test_native_leaf_evidence_does_not_use_openssl(self):
        with local_server() as port, patch.object(qra_openssl, "detect") as detect:
            report = qra.assess("127.0.0.1", port, 1, [], ca_file=FIXTURES / "ca.pem")
        detect.assert_not_called()
        self.assertEqual(report["connectivity"]["schema_version"], 2)
        evidence = report["observations"][0]
        self.assertEqual(evidence["status"], "authenticated")
        self.assertEqual(len(evidence["leaf"]["sha256_der"]), 64)
        self.assertIsNone(evidence["negotiated_group"])
        self.assertNotIn("der", evidence)

    def test_missing_runtime_stays_not_tested(self):
        missing = {"status": "unavailable", "reason": "openssl_not_found", "groups": []}
        with local_server() as port, patch.object(qra_openssl, "detect", return_value=(None, missing)):
            report = qra.assess("127.0.0.1", port, 1, [], hybrid_group=HYBRID,
                                ca_file=FIXTURES / "ca.pem")
        self.assertEqual(report["observations"][1]["status"], "not_tested")
        self.assertEqual(report["findings"][0]["rule_id"], "hybrid_evidence_incomplete")


class OpenSSLParserTests(unittest.TestCase):
    def test_subprocess_discards_application_stdout_for_handshakes(self):
        status, diagnostics = qra_openssl._run(
            Path(sys.executable), ["-c", "import sys; print('payload'); print('diagnostic', file=sys.stderr)"],
            2, diagnostics_only=True,
        )
        self.assertEqual((status, diagnostics.strip()), ("ok", "diagnostic"))

    def test_subprocess_time_and_output_limits(self):
        for script, timeout, expected in (("import time; time.sleep(5)", 0.1, "timeout"),
                                          ("print('x' * 200000)", 2, "output_limit")):
            with self.subTest(expected=expected):
                status, output = qra_openssl._run(Path(sys.executable), ["-c", script], timeout)
                self.assertEqual((status, output), (expected, ""))

    def test_group_and_authentication_required(self):
        group = f"Negotiated TLS1.3 group: {HYBRID}\n"
        self.assertEqual(qra_openssl.parse_handshake("ok", AUTHENTICATED + group, [HYBRID])["group_id"], 4588)
        for output, offered in [
            (AUTHENTICATED, [HYBRID]),
            (AUTHENTICATED + group + "Peer Temp Key: X25519, 253 bits\n", [HYBRID, "X25519"]),
            (AUTHENTICATED + group, ["X25519"]),
            (AUTHENTICATED.replace("Verification: OK", "Verification: failed") + group, [HYBRID]),
            (AUTHENTICATED + "Peer Temp Key: X25519MLKEM768, 253 bits\n", [HYBRID]),
        ]:
            with self.subTest(output=output, offered=offered):
                self.assertEqual(qra_openssl.parse_handshake("ok", output, offered)["status"], "inconclusive")

    def test_certificate_failure_cannot_verify_hybrid(self):
        evidence = qra_openssl.parse_handshake(
            "failed", AUTHENTICATED + "verify error:num=62:hostname mismatch\n", [HYBRID],
        )
        self.assertEqual(evidence["status"], "failed")
        self.assertFalse(evidence["certificate_verified"])
        self.assertEqual(evidence["verify_code"], 62)

    def test_ipv6_scope_and_dns_identity_are_separate(self):
        with patch.object(qra_openssl, "_run", return_value=("failed", "")) as run:
            qra_openssl.handshake(Path("openssl"), "fe80::1", 443, 3, "example.test", [HYBRID], 1, None)
        args = run.call_args.args[1]
        self.assertIn("[fe80::1%3]:443", args)
        self.assertEqual(args[args.index("-verify_hostname") + 1], "example.test")
        self.assertEqual(args[args.index("-servername") + 1], "example.test")


@contextmanager
def openssl_server(executable, groups):
    with subprocess.Popen(
        [str(executable), "s_server", "-accept", "127.0.0.1:0", "-cert", str(FIXTURES / "localhost.pem"),
         "-key", str(FIXTURES / "localhost-test-key.pem"), "-tls1_3", "-groups", groups,
         "-num_tickets", "0", "-www"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    ) as server:
        ports = queue.Queue()
        def read_port():
            for line in server.stdout:
                if line.startswith("ACCEPT 127.0.0.1:"):
                    ports.put(int(line.strip().rsplit(":", 1)[1]))
        thread = Thread(target=read_port, daemon=True)
        thread.start()
        try:
            yield ports.get(timeout=5)
        finally:
            server.terminate()
            server.wait(timeout=5)
            thread.join(timeout=5)


class OpenSSLLoopbackTests(unittest.TestCase):
    def test_hybrid_success_classical_fallback_and_hostname_rejection(self):
        if os.getenv("NETOPS_REQUIRE_HYBRID") != "1":
            self.skipTest("hybrid loopback runs in the dedicated OpenSSL job")
        executable, capability = qra_openssl.detect(2)
        self.assertIn(HYBRID, capability["groups"], "The OpenSSL executable must support X25519MLKEM768")
        for group, expected in ((HYBRID + ":X25519", ["hybrid_verified", "hybrid_verified"]),
                                ("X25519", ["classical_observed", "failed"])):
            with self.subTest(group=group), openssl_server(executable, group) as port:
                ca_file = FIXTURES / "ca.pem"
                report = qra.assess("127.0.0.1", port, 2, [], hybrid_group=HYBRID,
                                    hybrid_only=True, ca_file=ca_file)
                self.assertEqual([item["status"] for item in report["observations"][1:]], expected)
                self.assertEqual(report["observations"][0]["leaf"]["algorithms"]["public_key_algorithm"],
                                 "rsaEncryption")
                rejected = qra_openssl.handshake(
                    executable, "127.0.0.1", port, 0, "wrong.example", ["X25519"], 2, ca_file,
                )
                self.assertFalse(rejected["certificate_verified"])
