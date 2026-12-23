<p align="center">
  <img src="assets/branding/banner.svg" alt="MILITARY CYBER RANGE — DIGITAL TWIN &amp; OCSF TELEMETRY" width="100%"/>
</p>

<p align="center">
  <a href="#problem-statement">Problem</a> ·
  <a href="#proposed-solution">Solution</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#system-architecture">Architecture</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#testing--evaluation">Testing</a> ·
  <a href="#security-considerations">Security</a>
</p>

---

**MILITARY CYBER RANGE** — 6-enclave defense network simulator with OCSF v1.3.0 streams & kill-chain ML.

## Working Product Showcase

<p align="center">
  <img src="assets/demos/demo.gif" alt="MILITARY CYBER RANGE Live Demonstration" width="92%"/>
</p>

| Api Docs | Mobile |
| :---: | :---: |
| ![Api Docs](assets/screenshots/api-docs.png) | ![Mobile](assets/screenshots/mobile.png) |

| Overview |
| :---: |
| ![Overview](assets/screenshots/overview.png) |

---

## Problem Statement

Evaluating SOC detection pipelines on synthetic toy logs suffers from label leakage and unrealistic zero-noise baselines.

## Proposed Solution

This digital twin cyber range simulates 36 assets across 6 military network enclaves from a deterministic SHA-256 master seed, isolating ground-truth labels on a separate bus while evaluating 8 deterministic rules + IsolationForest + XGBoost on held-out seeds.

---

## Core Capabilities

- 36 simulated assets across DMZ, NIPRNet, TOC, SIPRNet, Tactical Edge, and SCADA enclaves
- OCSF v1.3.0 normalized EVTX, `auth.log`, Zeek, PAN-OS, and Suricata telemetry + Scapy PCAPs
- Strict held-out seed evaluation (`351,138` test vectors) with isolated ground-truth channel

---

## System Architecture

<p align="center">
  <img src="docs/architecture/system-architecture.svg" alt="MILITARY CYBER RANGE System Architecture" width="100%"/>
</p>

```mermaid
flowchart LR
  Sim[6-Enclave Simulator] --> OCSF[OCSF v1.3.0 Normalizer]
  OCSF --> Bus[asyncio / Redpanda Bus]
  Bus --> Det[8 Rules + IsoForest + XGBoost]
  Det --> Corr[Attack-Chain Reconstructor]
```

---

## Technology Stack

Python 3.11+, FastAPI, OCSF v1.3.0, XGBoost, IsolationForest, Scapy, Redpanda, OpenSearch

---

## Installation

```bash
git clone https://github.com/nayefsiddique-eng/Cyber-Defense-for-Military-Networks.git
cd Cyber-Defense-for-Military-Networks && pip install -r requirements.txt
python -m src.main api
```

See [`.env.example`](.env.example) for required environment variables and [`CONTRIBUTING.md`](CONTRIBUTING.md) for development guidelines.

## API & Interactive Documentation

When running locally, interactive OpenAPI / Swagger documentation is served at `http://127.0.0.1:8000/docs`.

---

## Testing & Evaluation

- **Held-Out Seeds (5–6, `351,138` vectors):** `0.915` micro-F1 (`0.960` malicious-vs-benign), `0.0057%` FPR (`20` false positives across `350,010` benign vectors), `0.21 ms` p50 inference, `16/16` campaign stages detected.
- **Automated Suite:** `67` `pytest` tests verifying determinism, losslessness, and zero label leakage.

---

## Security Considerations

Ground-truth labels publish exclusively to `telemetry.groundtruth.labels`, structurally unreachable from the detection path.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and disclosure practices.

## Known Limitations

Brute-force entity recall (`0.403`) reflects password spraying spreading single attempts across accounts (caught at source IP by `PS-001`).

## Roadmap

- Suricata live EVE replay integration in Full Docker Compose mode
