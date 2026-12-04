# Windows installation and troubleshooting walkthrough

This walkthrough gets the toolkit running in PowerShell, then shows how to try the offline demo and verify the installation.

## Requirements

- Git and Python 3.11+ with the Windows Python launcher.
- A new checkout directory; the commands preserve any existing directory.
- The public repository can be cloned without signing in.

## Install and verify

PowerShell:

```powershell
$ErrorActionPreference = 'Stop'
$demoPath = Join-Path $env:USERPROFILE 'Documents\network-ops-toolkit-demo'
if (Test-Path -LiteralPath $demoPath) {
    throw 'Demo folder already exists. Choose a new folder name; do not overwrite it.'
}
git clone https://github.com/ikayofoegbu/network-ops-toolkit.git $demoPath
if ($LASTEXITCODE -ne 0) { throw 'Clone failed.' }
Set-Location -LiteralPath $demoPath
```

Create an isolated environment and run the offline demo:

```powershell
py -3 -m venv .venv
if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
& .\.venv\Scripts\python.exe -m pip install -e .
if ($LASTEXITCODE -ne 0) { throw 'Installation failed.' }
& .\.venv\Scripts\python.exe -m netops demo
if ($LASTEXITCODE -ne 0) { throw 'Offline demo failed.' }
```

The demo prints a simulated connectivity report without contacting a server. To try the quantum-readiness inventory the same way:

```powershell
& .\.venv\Scripts\python.exe -m netops qra --inventory examples\qra-inventory.json --json
```

## Run automated tests

```powershell
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { throw 'Test suite failed.' }
```

The suite discovers 68 tests. The hybrid integration test may be skipped when the required OpenSSL capability is unavailable; the dedicated Linux CI job requires it. The other integration tests use temporary loopback listeners. The examples below are simulated.

## Run the troubleshooting cases

Run these separately, in order, from the fresh checkout root:

```powershell
& .\.venv\Scripts\python.exe examples\troubleshooting_cases.py dns-failure
& .\.venv\Scripts\python.exe examples\troubleshooting_cases.py tcp-refused
& .\.venv\Scripts\python.exe examples\troubleshooting_cases.py tls-failure
& .\.venv\Scripts\python.exe examples\troubleshooting_cases.py tls-failure --json
```

Text output displays `[SYNTHETIC DEMO — NO NETWORK TRAFFIC]`. The TLS case
shows TCP connected, TLS failed, `certificate_invalid` and JSON schema 2.
All example-renderer commands return 0 when printing succeeds, because their
failure results are intentionally simulated. The actual `netops probe` has
different exit semantics: it returns 1 when the requested connection or TLS
validation fails. See the [README](../README.md) for live-probe usage.
