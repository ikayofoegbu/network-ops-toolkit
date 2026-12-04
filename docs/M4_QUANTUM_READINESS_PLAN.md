# Quantum Readiness Assessment: design and delivery

The **Quantum Readiness Assessment (M4)** and **hybrid TLS migration lab (M5)** are implemented on `main`. Start with the [offline QRA example](../README.md#try-qra-offline), see the [lab findings and reproduction steps](../lab/m5/README.md), or inspect the [recorded Linux results](../lab/m5/results-linux.json).

QRA separates evidence of an authenticated TLS 1.3 negotiated group from the certificate signature. The completed lab verified classical baseline, hybrid compatibility, hybrid-only enforcement and rollback on loopback. Certificate authentication remained classical; the lab did not assess production traffic.

## Design record

The sections below preserve the pre-implementation audit and decision criteria. The baseline was audited on 2026-12-03 at `c79b6276a191e65af598f1d8b32680266ebcbee9`. For the shipped behavior, see [M4 implementation and review notes](#m4-implementation-and-review-notes).

## Repository audit

| Area | Baseline | Implication for M4 |
| --- | --- | --- |
| Entry points | `python -m netops` and the installed `netops` command use `src/netops/cli.py`. Commands are `probe` and `demo`. | Add an opt-in `qra` command with its own formatter and exit semantics. |
| Discovery and TCP | `diagnostics.py` validates a single hostname or IP and port, resolves IPv4/IPv6, deduplicates, attempts at most eight addresses, and supports injected resolver and connector functions. Timeouts are per phase. System DNS resolution has no toolkit-imposed timeout. | Reuse validation, resolution and bounded connections. Preserve the resolved socket address, including IPv6 scope. Pin all follow-up handshakes to an already-resolved, authorized address. |
| TLS | `tls.py` validates trust and hostname on the original TCP connection. Each successful attempt records protocol, cipher and elapsed time. It collects neither parsed certificate algorithms nor the negotiated group. | Collect certificate evidence inside an opt-in observer before socket closure. Keep default context verification and the existing probe connection behavior. |
| Dependencies | Python 3.11+, zero runtime packages, setuptools `>=77.0.3` for builds. | Keep the Python path stdlib-only. Use an optional system OpenSSL executable for algorithm enrichment and group verification. |
| Report contracts | TCP and synthetic demo use schema 1. TLS opt-in uses schema 2, renames the timeout field to `timeout_per_phase_seconds`, and adds top-level and per-attempt TLS observations. Any validated address can yield `tls_validated`, with failures preserved per address. Contracts are expressed in code, examples and tests. | Keep both legacy outputs and exit codes stable. Use a separate, versioned QRA envelope with per-attempt evidence and explicit coverage. |
| Automated coverage | 58 tests passed on Linux / Python 3.12.16, including five IPv4 loopback tests. The workflow defines six Ubuntu/Windows jobs across Python 3.11–3.13, with dependency, compilation, and CLI checks. The baseline suite covers refusal, timeout, trust failure, hostname mismatch, mixed addresses, CLI contracts and deterministic fixtures. | Retain the matrix. Add QRA format and parsing regressions plus a pinned OpenSSL loopback job. macOS and IPv6 TLS interoperability are outside demonstrated baseline coverage. |

A local in-process `trace` run reported 92% line coverage for `cli.py`, 94% for
`diagnostics.py` and 100% for `tls.py`. Branches and worker threads were outside
that measurement. All six jobs passed on the
[baseline commit's CI run](https://github.com/ikayofoegbu/network-ops-toolkit/actions/runs/41965195285/jobs).
GitHub reported `main` as unprotected and returned no repository rulesets.
The explicit approval gate below applies.

### OpenSSL feasibility check

The executable and Python both reported OpenSSL 3.5.9. The executable listed
all three RFC 10024 groups. Python 3.12 exposed the peer certificate but no
public negotiated-group accessor in this runtime. Using existing localhost
test certificates and three disposable IPv4 loopback listeners:

| Server group | Client offer | Observed result |
| --- | --- | --- |
| X25519 | X25519 | Validated TLS 1.3. OpenSSL printed `Peer Temp Key: X25519`. |
| X25519 | X25519MLKEM768 | Handshake failed with generic alert 40. |
| X25519MLKEM768 | X25519MLKEM768 | Validated TLS 1.3. OpenSSL printed `Negotiated TLS1.3 group: X25519MLKEM768`. |

Both successful sessions used `TLS_AES_256_GCM_SHA384` and reported an RSA-PSS
handshake signature. This is the acceptance case for keeping the cipher suite,
handshake signature and negotiated group independent. A generic TLS alert is
insufficient evidence of peer group policy. These were backend feasibility
checks. An independent loopback check with the same OpenSSL version also
confirmed that a hybrid offer with an incorrect hostname exited 1 with
certificate verification error 62. Toolkit integration and cross-platform
output parsing remain to be tested.

## Implementation phases

### 1. Explicit scope and inventory

- Add `netops qra --host HOST --port PORT [--json]` for direct TLS on one
  operator-supplied, authorized service. Support an offline, versioned
  JSON inventory of explicit endpoints and operator metadata. Validate entries
  before any network work and require an explicit target for an active run.
- Capture asset ID, logical TLS identity, port, resolved address, UTC observation
  time and evidence source. Accept owner, TLS termination point, authorization reference,
  dependencies, criticality, sensitivity and confidentiality lifetime as operator-supplied fields. Retain
  provenance and leave absent fields unknown.
- Reuse the eight-address maximum. Use a fixed probe budget per address, capped
  execution time for subprocesses, and explicit skipped-address counts. Document
  system DNS timing separately. Omit CIDR expansion, autodiscovery, credentialed
  inspection and fleet scheduling. This inventory covers observed TLS endpoints
  and operator-supplied context.

### 2. Certificate and algorithm evidence

- On a verified Python handshake, record TLS version, cipher suite, leaf validity
  and SHA-256 DER fingerprint. Keep certificate subject-public-key algorithm and
  parameters, issuer signature algorithm, TLS CertificateVerify signature scheme
  and negotiated group in distinct fields, each with its own evidence source.
- Enrich the verified leaf DER offline with OpenSSL X.509 inspection when
  supported. Record normalized algorithm identifiers and key parameters where
  the parser can identify them unambiguously. Use public Python chain APIs when
  available and label leaf-only coverage otherwise. Never make chain-wide
  algorithm claims from a leaf. Invalid peer certificates retain validation
  diagnostics. Never retry with peer verification disabled.
- Cover missing and unknown algorithms, certificate-chain gaps and expiry,
  including distinct observations on mixed IPv4/IPv6 addresses. Treat all
  certificate text as untrusted input.

### 3. Optional OpenSSL backend and hybrid verification

- Resolve the executable once. Detect required commands, effective TLS 1.3 groups
  and output capabilities at runtime, in addition to reporting the executable
  version. A version number, KEM listing or locally available group only describes
  the client environment. Distinguish absent executable, unusable command,
  unavailable group and unavailable negotiated-group evidence.
- Offer an opt-in hybrid check. On each eligible, authorized address run one
  fresh TLS 1.3 comparison handshake with an explicit hybrid-plus-classical offer
  and, when requested, one with only the selected hybrid group. Start with
  `X25519MLKEM768`. Recognize all three RFC 10024 groups using an explicit
  name/codepoint mapping. Keep experimental Kyber groups outside standardized
  hybrid verification. Capture what was offered and negotiated for each run.
- Connect to the pinned numeric address and preserve DNS SNI and DNS identity
  verification. For an IP identity, verify the IP SAN and omit DNS SNI. Require
  fatal certificate verification, a completed TLS 1.3 handshake and an
  unambiguous supported group observation from that same handshake before
  asserting `hybrid_verified`. Document backend-specific trust and allow an
  explicit CA file for lab reproducibility. Report the resolved address and
  fingerprint per handshake when available, including any leaf mismatch.
- Invoke a trusted executable directly using a fixed argument list, bounded
  stdout/stderr and timeout with cleanup. Use controlled configuration and
  provider loading, disabled stdin except for offline DER, and no application
  payload, resumption, redirects or key logging. Parse supported output variants
  conservatively. On unknown or conflicting output, retain a reason and mark
  the observation inconclusive.

### 4. Report and findings

Use a QRA schema version 1 envelope with `report_type: quantum_readiness`.
Keep the baseline connectivity report nested and intact. Add `inventory`,
`capabilities`, `observations` and `findings` with stable IDs and evidence
references. Each observation identifies address, identity, probe mode, backend
version, trust result, protocol, cipher, group and reason where available. Track
collection and verification independently. CLI status 0 denotes report
production, including partial results. Status 1 denotes operational failure
before report production and status 2 denotes usage error.

| Finding | Required evidence | Follow-up |
| --- | --- | --- |
| Hybrid verified | Authenticated TLS 1.3 handshake with a recognized hybrid group | Record the tested address, identity and offer. Review PKI separately if classical authentication remains. |
| Classical observed | Successful handshake with an identified classical group | Compare client offers, verify endpoint policy with the owner and prioritize systems carrying long-lived sensitive data. |
| Hybrid not negotiated in tested offer | A verified comparison handshake selected a classical group with a hybrid group offered | Review group order and intermediaries, then rerun the same controlled test. |
| Hybrid-only attempt failed | A constrained attempt failed with the recorded error or timeout | Diagnose trust, path or negotiation using controlled evidence. Avoid inferring universal peer support from failure. |
| Not assessed or inconclusive | Missing runtime capability, missing output, skipped address or insufficient evidence | Report the precise gap and the additional evidence needed. |

Record mixed results and coverage per address. Findings can cite certificate
algorithms and the relevant policy version, with confidence and a migration
action tied to the evidence. Use key-establishment evidence to inform exposure
of long-lived confidential traffic and treat certificate/PKI migration as a
separate workstream. Rank suggested actions by confidentiality lifetime,
sensitivity, exposure, criticality, ownership and migration lead time.
Record a priority rationale and the inputs that remain unknown. An observed
TLS terminator provides evidence for that hop. Assess a separately authorized
upstream hop before drawing conclusions about end-to-end coverage. Use NIST IR 8547 for transition planning. Avoid an aggregate
readiness score or a compliance verdict from endpoint observations.

### 5. Regression, security review and release gates

- Compare legacy CLI text, JSON structures, exit codes and `probe()` arguments
  with the baseline. Verify existing golden examples and that baseline paths
  do not launch OpenSSL or open additional connections.
- Unit-test report contracts, inventory validation, command construction and
  parser variants. Cover old/absent OpenSSL, provider mismatch, malformed,
  oversized or contradictory output, DNS failure, timeouts, untrusted or
  mismatched identity, no group evidence and partial-address success. Test
  subprocess cleanup, control-character handling and pinned address/identity
  construction. Use fixtures for Windows-specific paths and IPv6 formatting.
- Run real classical, hybrid, incompatible-group and trust-failure loopback
  cases on a pinned hybrid-capable runtime. Keep the main matrix independent of
  the optional executable. Never send test or CI traffic to public endpoints.
- Review target authorization, re-resolution, executable/config trust,
  subprocess lifetime, redaction and evidence wording before requesting
  review. Keep certificates in memory when practical. Reports omit raw
  certificate dumps, private keys, session material and raw subprocess logs by
  default. Do not introduce proprietary or custom cryptographic primitives.
- Open a review PR with CI results, a redacted QRA example and security review
  evidence. Merge into `main` only with owner approval. Request separate
  approval for live portfolio changes after validating the claims against the
  merged release or completed lab, as applicable.

### M4 implementation and review notes

- The active assessment takes one explicitly selected hostname or IP address
  and port. It preserves the existing eight-address budget. OpenSSL only
  repeats handshakes against numeric addresses for which Python authenticated
  the same service identity. The inventory-only path performs no DNS or TLS.
- OpenSSL executes directly from an absolute path. Its subprocess has a
  deadline, bounded diagnostics, no shell and no TLS application output in the
  parser input. Per-process configuration avoids external OpenSSL provider and
  key log overrides. Both backends require certificate and identity validation.
- QRA captures certificate algorithm evidence from the Python leaf DER. Optional
  OpenSSL handshakes record group and authentication evidence from their own
  sessions. Brief OpenSSL diagnostics cannot bind those sessions to the Python
  leaf fingerprint. Python 3.13 and newer report presented-chain and verified
  path fingerprints where available. Algorithm evidence remains leaf-scoped.
- Local release checks use OpenSSL 3.5.9 and loopback trust fixtures. The dedicated
  CI job uses the Ubuntu 26.04 OpenSSL package and logs its version. The base CI
  matrix keeps testing the QRA path without an external executable. Example
  hybrid outcomes include authenticated hybrid selection, authenticated classical
  fallback, failure of a hybrid-only offer against a classical-only server, and
  failed identity verification. M5 interoperability and benchmarks are separate.

## M5 Controlled TLS migration lab

The [completed runbook](../lab/m5/README.md) documents the implemented loopback setup, measured results and boundaries. The design brief below is retained for context; its optional intermediary and constrained-path scenarios were not part of the recorded run.

Use an isolated loopback or private lab network with explicit targets, an
ephemeral lab CA, a pinned OpenSSL server/client and a second independently
implemented TLS stack with pinned versions, such as Go `crypto/tls` after
confirming group support and an independent way to observe the selected group. Keep the server, certificate,
cipher policy and network conditions fixed while changing group policy.

1. Capture the classical X25519 baseline with QRA and corroborate the observed
   group from server logs or a controlled ServerHello capture. Correlate with
   the completed, authenticated QRA handshake from the same connection.
2. Enable hybrid negotiation with classical compatibility. Demonstrate a
   verified hybrid session, a successful legacy-client connection selecting
   X25519 and an expected failure when the client and server lack a common
   group. Enforce hybrid-only in an isolated case and verify the expected
   legacy-client failure.
3. Compare interoperability across client implementations and optionally a
   controlled TLS intermediary or path with constrained MTU. Record the
   address/identity, versions, group, failures and matching QRA evidence.
4. Benchmark full handshakes with resumption disabled. Alternate scenarios,
   warm up, report sample counts, p50/p95 handshake duration, failure rate and
   bytes on the wire. Define timing boundaries and capture conditions. Exclude
   process startup time from handshake latency or report it separately. Treat
   results as specific to the pinned environment. Define any numeric performance
   budget before evaluating the results, based on the modeled deployment.
5. Revert to classical policy and verify the rollback with QRA. Deliver a
   reproducible runbook, sanitized reports, a measured comparison and a short
   release-ready case study. Publish any portfolio update after approval.

## Primary references

- [NIST FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST SP 800-227, KEM recommendations](https://csrc.nist.gov/pubs/sp/800/227/final)
- [NIST IR 8547, final transition guidance](https://csrc.nist.gov/pubs/ir/8547/final)
- [NIST CSWP 39 Update 1, cryptographic agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-cryptographic-agility/final)
- [RFC 8446, TLS 1.3](https://www.rfc-editor.org/info/rfc8446)
- [Go crypto/tls](https://pkg.go.dev/crypto/tls)
- [NCCoE migration and cryptographic discovery](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
- [RFC 10024, TLS 1.3 hybrid key agreement](https://www.rfc-editor.org/rfc/rfc10024.html)
- [IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)
- [OpenSSL 3.5 s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/)
- [OpenSSL 3.5 list](https://docs.openssl.org/3.5/man1/openssl-list/)
- [OpenSSL 3.5 x509](https://docs.openssl.org/3.5/man1/openssl-x509/)
- [Python ssl documentation](https://docs.python.org/3/library/ssl.html)
