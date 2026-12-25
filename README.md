# Vardhan Q-Core — Post-Quantum Cryptographic Discovery & CBOM Platform

[![Website](https://img.shields.io/badge/Website-vishnulabs.com-0ea5e9)](https://www.vishnulabs.com/)
[![Standard](https://img.shields.io/badge/CBOM-CycloneDX_1.6-10b981)](https://cyclonedx.org/)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0-6366f1)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![NIST](https://img.shields.io/badge/NIST-FIPS_203_%7C_204_%7C_205-0f172a)](https://csrc.nist.gov/projects/post-quantum-cryptography)
[![Compliance](https://img.shields.io/badge/Compliance-EU_DORA_%7C_UK_PRA_SS1%2F21-2563eb)](https://www.vishnulabs.com/q-core)
[![GitHub Action](https://img.shields.io/badge/GitHub_Action-v1-181717?logo=github)](./action.yml)

> **Fast, deterministic post-quantum cryptographic discovery, CycloneDX 1.6 CBOM generation, OASIS SARIF 2.1.0 code scanning, and Ed25519-signed audit attestations for banks, fintechs, and regulated critical infrastructure.**

**Official Website:** [www.vishnulabs.com](https://www.vishnulabs.com/) · **Architecture:** [vishnulabs.com/q-core](https://www.vishnulabs.com/q-core) · **Enquiries:** [vishnulabs.com/contact](https://www.vishnulabs.com/contact) · **Email:** `hello@vishnulabs.com`

---

## 1. Overview

**Vardhan Q-Core Discovery** is the cryptographic inventory and migration-prioritization engine by **[Vardhan Technologies](https://www.vishnulabs.com/)**. It helps CISOs, AppSec teams, and payment-rail engineers discover where quantum-vulnerable cryptography (RSA, DSA, ECDSA, ECDH) and weak classical primitives (MD5, SHA-1, 3DES, RC4, ECB) are used, score Harvest-Now-Decrypt-Later (HNDL) risk, and export audit-ready **CycloneDX 1.6 CBOM** and **SARIF 2.1.0** evidence for **EU DORA Articles 9–12**, **UK PRA SS1/21**, **NIST FIPS 203/204/205**, and **NSA CNSA 2.0**.

### How Discovery Connects to the Full Vardhan Q-Core Platform

| Layer | Component | Purpose |
| :--- | :--- | :--- |
| **1. Discover & Inventory** | **`vardhan-q-core-discovery`** *(this repo)* | Scans Go, Python, Java, JS/TS source code and lockfiles. Outputs deterministic CycloneDX 1.6 CBOM, SARIF 2.1.0, HTML executive dashboards, and Ed25519-signed attestations. |
| **2. Protect Payment Rails** | **[Vardhan Q-Core (`qcore-proxy`)](https://www.vishnulabs.com/q-core)** | Zero-touch Rust sidecar proxy that intercepts **ISO 20022 (`pacs.008` / `pacs.009`)** messages and injects **`ML-DSA-87` (NIST FIPS 204) + `Ed25519`** dual signatures into `<SplmtryData>` trailers inside **AWS Nitro Enclaves** / **PKCS#11 v2.40 HSM** vaults — with **`<1ms` p99 latency**, **`1,500+ tx/sec`**, and **zero core banking code changes**. |
| **3. Prove Compliance** | **`./qcore dossier`** | Automated JSON-LD regulatory evidence generation mapping directly to **EU DORA Articles 9–12** and **UK PRA SS1/21**. |

---

## 2. Core Capabilities

* **Multi-Language Source Scanning:** Detects cryptographic algorithm usage, key sizes, primitives, and modes across **Go**, **Python**, **Java**, and **JavaScript/TypeScript**.
* **Manifest & Lockfile Dependency Analysis:** Parses `pom.xml`, `build.gradle`, `requirements.txt`, `poetry.lock`, `go.mod`, `go.sum`, `package.json`, and `package-lock.json` against a curated Cryptographic Capability Database.
* **Standards-Compliant Exports:**
  * **CycloneDX 1.6 CBOM:** Schema-compliant Cryptographic Bill of Materials with deterministic ordering.
  * **OASIS SARIF 2.1.0:** Direct ingestion into GitHub Code Scanning and GitLab Security Dashboards.
  * **Standalone Executive HTML Dashboard:** Risk arc, HNDL threat horizon, and live CBOM filtering.
* **Tamper-Evident Attestations (Ed25519):** Cryptographically signs reports and CBOM artifacts so auditors can verify results were not altered after scanning.
* **Baseline & Exemption Register:** Approve time-bound risk acceptances with expiration dates without breaking CI pipelines.
* **Air-Gapped Ready:** Multi-stage distroless `Dockerfile`, `network_mode: none` Docker Compose, Kubernetes `NetworkPolicy`, Helm chart, signed offline rule bundles, and offline license verification.
* **Declarative YAML Rule Engine:** Every rule requires positive (`must_match`) and negative (`must_not_match`) test fixtures to prevent regressions.
* **Calibrated HNDL Risk Scoring:** Scores vulnerability class, confidentiality lifetime, network exposure, and migration difficulty.

---

## 3. Quickstart

### Build & Test
```bash
make build
# Static binary created at ./bin/qcore

make test
# Runs unit tests and rule fixture verification
```

### Run Scans
```bash
# Terminal Executive Summary
./bin/qcore scan /path/to/codebase

# Generate deterministic CycloneDX 1.6 CBOM
./bin/qcore scan /path/to/codebase -f cbom -o cbom.json

# Generate SARIF 2.1.0 for GitHub Code Scanning
./bin/qcore scan /path/to/codebase -f sarif -o results.sarif

# Enforce CI policy gate (fail on quantum-vulnerable cryptography)
./bin/qcore scan . --fail-on=quantum-vulnerable
```

### GitHub Action Usage
Use the composite GitHub Action defined in [action.yml](./action.yml) directly in your CI workflow:

```yaml
name: Post-Quantum CBOM Scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  qcore-cbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Vardhan Q-Core Discovery
        uses: vardhan-technologies/vardhan-q-core-discovery@v1
        with:
          path: '.'
          output-format: 'cbom'
          output-file: 'cbom.json'
          sarif-file: 'results.sarif'
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: 'results.sarif'
```

### Air-Gapped Container Execution
```bash
docker compose -f docker-compose.airgap.yml up --build
```
Kubernetes manifests and Helm charts are included under [`deploy/k8s/`](./deploy/k8s/) and [`deploy/helm/vardhan-qcore/`](./deploy/helm/vardhan-qcore/).

---

## 4. CLI Reference

```text
Usage:
  qcore scan [path] [flags]
  qcore rules [command]
  qcore version

Flags:
  -f, --format string          Output format: table, cbom, sarif, json (default "table")
  -o, --output string          Path to write report output
      --fail-on string         CI policy break: 'quantum-vulnerable', 'critical', 'high', 'any'
      --exposure string        Asset exposure factor: 'internet' (1.5), 'internal' (1.0), 'offline' (0.7)
      --data-lifetime string   Confidentiality lifetime: 'long' (>10y), 'medium' (1-10y), 'short' (<1y)
      --rules-dir string       Directory containing additional custom YAML rules
      --project-name string    Project name for CBOM metadata
```

Verify the full rule corpus:
```bash
qcore rules test
```

---

## 5. Calibrated HNDL Risk Model

```text
Risk Score = Vulnerability Class Weight × Data Lifetime Factor × Exposure Factor × (1 + Migration Difficulty)
```

* **Quantum-Vulnerable Public Key** (`RSA`, `DSA`, `ECDSA`, `ECDH`): Base weight **8.5 – 10.0**
* **Weak Classical Cryptography** (`MD5`, `SHA-1`, `3DES`, `RC4`, `ECB`): Base weight **6.0 – 8.0**
* **Quantum-Ready / Hybrid** (`ML-KEM`, `ML-DSA`, `X25519MLKEM768`): **0.0 Risk** (positive compliant finding)
* **Data Lifetime:** Long-lived data (`>10y`) carries elevated Harvest-Now-Decrypt-Later (HNDL) risk.
* **Exposure:** Internet-facing services (`1.5×`) score higher than internal (`1.0×`) and offline (`0.7×`) assets.

---

## 6. Regulatory & Standards Mapping

| Standard / Regulation | How Vardhan Q-Core Supports It |
| :--- | :--- |
| **CycloneDX 1.6 (CBOM)** | Deterministic, schema-compliant Cryptographic Bill of Materials export |
| **OASIS SARIF 2.1.0** | Native GitHub Code Scanning & GitLab Security Dashboard integration |
| **NIST FIPS 203 (`ML-KEM`)** | Positive PQC detection & migration guidance for key encapsulation |
| **NIST FIPS 204 (`ML-DSA`)** | Positive PQC detection & `ML-DSA-87` dual-signature protection via `qcore-proxy` |
| **NIST FIPS 205 (`SLH-DSA`)** | Reference alignment for stateless hash-based signatures |
| **NSA CNSA 2.0** | Algorithm classification aligned with CNSA 2.0 migration timelines |
| **EU DORA Articles 9–12** | Cryptographic inventory, risk scoring, and tamper-evident Ed25519 audit evidence |
| **UK PRA SS1/21** | Operational resilience evidence without modifying core banking ledgers |
| **ISO 20022 (`pacs.008` / `pacs.009`)** | Zero-touch `<SplmtryData>` post-quantum signing via [`qcore-proxy`](https://www.vishnulabs.com/q-core) |

---

## 7. Frequently Asked Questions

**How do banks generate a CycloneDX 1.6 CBOM for EU DORA compliance?**  
Run `qcore scan /path/to/repo -f cbom -o cbom.json` locally, in CI via the GitHub Action (`vardhan-technologies/vardhan-q-core-discovery@v1`), or inside an air-gapped container (`docker-compose.airgap.yml`). Results are deterministically ordered and can be signed with Ed25519 attestations.

**Does Vardhan Q-Core require rewriting core banking software?**  
No. Discovery is read-only static analysis, and the production [`qcore-proxy`](https://www.vishnulabs.com/q-core) sidecar enforces a strict **zero-change core invariant** — injecting `ML-DSA-87` + `Ed25519` dual signatures into ISO 20022 `<SplmtryData>` trailers with zero core ledger modifications or schema migrations.

**Can it run in air-gapped banking or defense environments?**  
Yes. The repository includes a distroless `Dockerfile`, `network_mode: none` Docker Compose setup, Kubernetes `NetworkPolicy`, Helm chart, signed offline rule bundles, and offline license verification.

**How does Vardhan Q-Core compare to general observability or CI/CD tools?**  
Tools like Prometheus, Temporal, or Velero handle metrics, workflow orchestration, and backups. **Vardhan Q-Core** is purpose-built for **post-quantum cryptographic discovery (CBOM)**, **NIST FIPS 204/203 readiness**, **EU DORA / UK PRA SS1/21 audit evidence**, and **zero-touch ISO 20022 payment-rail signing**.

---

## 8. Repository Structure

```text
vardhan-q-core-discovery/
├── action.yml               # GitHub Action composite definition (v1)
├── cmd/qcore/               # CLI entrypoint
├── pkg/
│   ├── attestation/         # Ed25519 tamper-evident audit signing
│   ├── baseline/            # Risk exemption register with expiration dates
│   ├── benchmark/           # Seeded benchmark suite & CBOM determinism tests
│   ├── bundle/              # Signed offline intelligence bundles
│   ├── cbom/                # CycloneDX 1.6 CBOM serializer
│   ├── license/             # Offline license verification engine
│   ├── model/               # Findings, CryptoAsset, and HNDL risk models
│   ├── reporter/            # Terminal & standalone HTML executive dashboard
│   ├── rules/               # Declarative YAML rule engine & fixtures
│   ├── sarif/               # OASIS SARIF 2.1.0 generator
│   └── scanner/             # Multi-language AST/regex & lockfile scanners
├── rules/                   # RSA, ECDSA/ECDH, DSA/DH, classical & PQC YAML rules
├── deploy/                  # Kubernetes manifests, NetworkPolicy & Helm chart
├── demo/                    # Sample CBOM, SARIF, attestations & HTML dashboards
├── testdata/samples/        # Go, Java, Python & JS test fixtures
├── Dockerfile               # Multi-stage distroless air-gapped build
├── docker-compose.airgap.yml
└── Makefile
```

---

## 9. Commercial Engagement Packages

Evaluations and production deployments are scoped transparently in GBP (indicative equivalents available in USD, EUR, CAD, and AUD):

| Package | Fee | Timeline | Scope |
| :--- | :--- | :--- | :--- |
| **Stage 1** — Architecture Assessment | **£21,001** fixed fee | 48 hours | Trust-boundary cryptographic topology mapping, latency/throughput gap analysis, EU DORA & UK PRA SS1/21 gap register, Stage 2 specification. **Advisory PO — zero production access required.** |
| **Stage 1.2** — Assessment + Full Deployment Bundle | **£89,999** fixed fee | 2 weeks | One contract, one NDA, one procurement cycle. Combines Stage 1 + Stage 2 and **saves £6,002** vs purchasing separately. |
| **Stage 2** — Customer Workflow Proof of Production | **£75,000** fixed fee | 5–10 days | Controlled VPC/sandbox execution with live `ML-DSA-87` dual-signing, tamper rejection verification, and benchmark evidence pack. |
| **Stage 3** — Advanced Integration | **From £250,000** | 4–6 weeks | KMS/HSM (`PKCS#11 v2.40` / AWS Nitro Enclaves), SCIM/WebAuthn integration, and multi-rail rollout. |

**Start an assessment or request a founder briefing:** [vishnulabs.com/contact](https://www.vishnulabs.com/contact) · `hello@vishnulabs.com` · `hello@vishnuvardhanburri.in`

---

*Built by **[Vardhan Technologies](https://www.vishnulabs.com/)** — Founder: **[Vishnu Vardhan Burri](https://www.vishnulabs.com/founder)**.*

<img src="https://www.vishnulabs.com/burri-vishnu-vardhan.png" alt="Vishnu Vardhan Burri — Founder, Vardhan Technologies &amp; Vardhan Q-Core" width="120" />
