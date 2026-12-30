# QuantumAudit PQC Readiness & CycloneDX 1.6 CBOM Gate

Audit live TLS 1.3 (`ML-KEM`), STARTTLS, SSH (`:22`), and source code / IaC repositories for Post-Quantum Cryptography (PQC) readiness directly in GitHub Actions. Emits a **CycloneDX 1.6 CBOM** (signed with NIST FIPS 204 `ML-DSA-87` when running on OpenSSL 3.5+) and **SARIF 2.1.0** for GitHub Code Scanning.

Zero external Python dependencies. Supports all 5 Policy-as-Code compliance profiles:
- `NIST_FIPS` (NIST FIPS 203-206 / IR 8547)
- `CNSA_2_0` (NSA CNSA 2.0 Level-5 Strict, Jan 2027)
- `EU_BSI_ANSSI` (EU BSI / ANSSI Hybrid-Mandatory)
- `PCI_DSS_4_0` (PCI-DSS 4.0 + PQC Readiness)
- `HIPAA_HNDL` (HIPAA Long-Lived PHI)

## Quick Start

```yaml
name: PQC Readiness & CBOM Gate
on: [pull_request, push]

permissions:
  contents: read
  security-events: write

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    container:
      image: python:3.13-slim-trixie # Ships OpenSSL 3.5+ with native ML-KEM & ML-DSA-87
    steps:
      - uses: actions/checkout@v4

      - uses: quantumaudit-net/pqc-action@v1
        with:
          repo: "."
          domains: "api.example.com"
          profile: "NIST_FIPS"
          cbom-out: "quantumaudit-cbom.cdx.json"
          sarif-out: "quantumaudit.sarif"
          fail-under-grade: "B"
          # Optional: sync runs into your QuantumAudit Cloud dashboard & generate a 30-day buyer link
          # upload-url: "https://quantumaudit.net"
          # api-key: ${{ secrets.QUANTUMAUDIT_API_KEY }}

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: quantumaudit.sarif
```

## Verify Signed CBOMs & Live Benchmarks
- **Free Live Domain Check:** [https://quantumaudit.net](https://quantumaudit.net)
- **Live 20-Domain State-of-PQC Index:** [https://quantumaudit.net/benchmarks](https://quantumaudit.net/benchmarks)
- **Public ML-DSA-87 CBOM Signature Verifier:** [https://quantumaudit.net/verify](https://quantumaudit.net/verify)

## License
MIT License — Copyright (c) 2026 Quantum Audit, LLC
