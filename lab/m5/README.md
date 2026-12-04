# Hybrid TLS migration lab (M5)

This lab exercises the M4 Quantum Readiness Assessment against four temporary
TLS 1.3 policies on IPv4 loopback. The runner accepts no remote targets,
creates a short-lived CA and server certificate, and removes both listeners and
their key material when it exits. Trust is scoped to the lab clients.

## What the lab verified

The recorded Linux run covered 240 measured handshake attempts across four policies. A dual rollout accepted both classical and hybrid clients, hybrid-only policy rejected classical clients, and rollback restored classical connectivity. QRA's negotiated-group observations were cross-checked with Go's TLS connection state.

[View the measured comparison](#measured-comparison) · [Open the recorded results](results-linux.json) · [Return to the toolkit quick start](../../README.md#quick-start)

The experiment verified hybrid **key exchange** on loopback. Certificate authentication stayed classical, and the timings are not production performance estimates.

## Reproduce

Use Python 3.11+, a Go 1.26 or newer compiler, and OpenSSL 3.5 with
`X25519MLKEM768` available to the executable and Python's TLS runtime. The recorded
run used Python 3.12.16, Go 1.26.10 and OpenSSL 3.5.9 on Linux x86-64. The lab
compiles the Go standard-library peer locally with external module downloads
disabled. No Go dependencies are added to the toolkit.

From the repository root, with OpenSSL in `PATH`:

```sh
python lab/m5/run.py --go /path/to/go/bin/go \
  --samples 30 --warmups 5 \
  --out /tmp/netops-m5-report.json --raw-out /tmp/netops-m5-attempts.json
```

Use new output filenames for each run. The optional raw report contains every
sample and warmup. The summary is emitted only after the runner has verified
the expected groups, allowed and rejected profiles, and agreement between stacks.

## Verification

For each stage, the runner invokes the repository's `netops qra` CLI against the
Go server. It compares QRA's authenticated negotiated-group result with Go's
connection state for the same session. The server records each of the three
sessions in order: Python baseline, OpenSSL comparison offer, and OpenSSL
hybrid-only offer. Only the last two expose the group through QRA. The
comparison holds the identity and CA fixed. Independent Go clients then measure
the same group policies on a separate OpenSSL server.

| Server policy | QRA comparison offer | QRA hybrid-only offer | Classical Go client | Hybrid Go client |
| --- | --- | --- | ---: | ---: |
| Classical baseline | X25519 | Rejected | 30/30 | 0/30 |
| Dual rollout | X25519MLKEM768 | X25519MLKEM768 | 30/30 | 30/30 |
| Hybrid enforcement | X25519MLKEM768 | X25519MLKEM768 | 0/30 | 30/30 |
| Classical rollback | X25519 | Rejected | 30/30 | 0/30 |

The policy explicitly limits supported groups in each server. The observed
failures are expected compatibility failures for those lab profiles. Rollback
restored classical connectivity and the original selected group.

## Measured comparison

Each row uses successful fresh handshakes from an individual Go client profile
against the OpenSSL server. The server cipher is fixed to
`TLS_AES_128_GCM_SHA256`. The run uses the same ECDSA certificate and CA
throughout, disables resumption, and alternates client profile order within each
stage. Thirty measured attempts per profile follow five warmups.

| Policy and client | p50 handshake (ms) | p95 handshake (ms) | Client TLS bytes, p50 | Server TLS bytes, p50 |
| --- | ---: | ---: | ---: | ---: |
| Classical baseline with classical client | 0.658 | 0.843 | 287 | 824 |
| Dual rollout with classical client | 0.664 | 1.040 | 287 | 834 |
| Dual rollout with hybrid client | 0.914 | 1.867 | 1,471 | 1,912 |
| Hybrid enforcement with hybrid client | 0.881 | 1.223 | 1,471 | 1,912 |
| Classical rollback with classical client | 0.684 | 0.950 | 287 | 824 |

During dual rollout the hybrid client used 2,262 additional TLS bytes for the
handshake. Its measured median was 0.250 ms higher in this loopback run.
Timing covers the client's TLS handshake after TCP connects. Byte counts are
from reads and writes on the client's socket during that interval. Both metrics
exclude process startup, TCP/IP headers, application data and connection close.
CPU, WAN latency, MTU constraints and production intermediaries were outside this
run. Treat the latency figures as measurements of this environment. The
certificate authentication stayed classical in every stage.

[Recorded results and per-session QRA evidence](results-linux.json) ·
[Go TLS connection state](https://pkg.go.dev/crypto/tls#ConnectionState) ·
[RFC 10024](https://www.rfc-editor.org/info/rfc10024)
