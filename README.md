# RDRS — Ransomware Detection & Response System

![Python](https://img.shields.io/badge/Python-3.14-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-REST_API-009688)
![Docker](https://img.shields.io/badge/Docker-Containerized-2496ED)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57)
![Tests](https://img.shields.io/badge/Verified_Tests-5072_passed-brightgreen)
![Version](https://img.shields.io/badge/Version-1.1.0--rc1-blue)
![Safety](https://img.shields.io/badge/Mode-Simulation_Only-orange)

[![CI](https://github.com/Muhammedsinanrp/Ransomware-Detection-Response-System/actions/workflows/ci.yml/badge.svg)](https://github.com/Muhammedsinanrp/Ransomware-Detection-Response-System/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Overview

RDRS is a Python-based defensive cybersecurity platform designed to detect simulated ransomware behavior through real-time filesystem monitoring, behavioral analysis, Shannon entropy analysis and threat correlation.

The project demonstrates SOC monitoring, detection engineering, incident investigation, evidence preservation components and secure application deployment.

## Key Features

- Real-time filesystem monitoring using Watchdog
- Behavioral and Shannon entropy analysis
- CPU and process telemetry
- Weighted threat scoring
- Alert correlation and incident management
- SQLite incident persistence
- FastAPI REST API
- Interactive SOC dashboard
- PDF incident reporting
- Evidence preservation and authorization components
- SHA-256 evidence integrity verification
- Content-addressed evidence deduplication
- Bounded behavior and process tracking
- Transactional incident correlation and detection receipts
- Event observation and provenance validation
- Persistent execution identity validation components
- Cross-process execution reservation safeguards
- Read-only response planning components
- Hardened Docker deployment
- Automated regression testing

## SOC Dashboard

![RDRS SOC Dashboard](docs/screenshots/dashboard.png)

Live dashboard showing two simulated critical incidents with threat scores of 95/100.

## System Architecture

    Sandbox Filesystem
            |
      Watchdog Monitor
            |
    Behavioral + Entropy Analysis
            |
       Alert Correlation
            |
        Threat Scoring
            |
       Incident Manager
            |
          SQLite
            |
      Read-only FastAPI
            |
    SOC Dashboard + PDF Reports

## Technology Stack

| Component | Technology |
|---|---|
| Programming | Python 3.14 |
| Filesystem Monitoring | Watchdog |
| Process Monitoring | psutil |
| API | FastAPI, Uvicorn |
| Database | SQLite, SQLAlchemy |
| Configuration | YAML, Pydantic |
| Logging | Loguru |
| Reporting | ReportLab |
| Testing | pytest, pytest-cov |
| Deployment | Docker Compose |
| Automation | GitHub Actions |

## Docker Installation

Requirements: Git, Docker Engine and Docker Compose.

    git clone https://github.com/Muhammedsinanrp/Ransomware-Detection-Response-System.git
    cd Ransomware-Detection-Response-System
    sudo docker compose build
    sudo docker compose up -d --wait

Dashboard: http://127.0.0.1:8001

API documentation: http://127.0.0.1:8001/docs

Stop the application:

    sudo docker compose down

## Native Linux Installation

    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    mkdir -p data/sandbox data/quarantine logs
    chmod 700 data/quarantine

Start the monitor:

    .venv/bin/python -m app.core.file_monitor

Start the API in another terminal:

    .venv/bin/python -m app.api.server

Native dashboard: http://127.0.0.1:8000

## Detection Configuration

| Indicator | Threshold |
|---|---:|
| Rapid file modifications | 20 |
| Mass file renames | 10 |
| Extension changes | 10 |
| Shannon entropy | 7.5 bits/byte |
| CPU spike | 85% |
| Correlation window | 60 seconds |
| Warning severity | 40 |
| Critical severity | 70 |

## REST API

| Method | Endpoint | Description |
|---|---|---|
| GET | / | SOC dashboard |
| GET | /api/health | Application health |
| GET | /api/summary | Incident statistics |
| GET | /api/incidents | Incident listing |
| GET | /api/incidents/{id} | Incident details |
| GET | /api/incidents/{id}/report | PDF incident report |
| GET | /docs | API documentation |

## Verified Testing Results

| Verification | Result |
|---|---|
| Native regression | 5,072 passed |
| Docker regression | 5,072 passed |
| Total successful test executions | 10,144 |
| Final regression failures | 0 |
| Native test duration | 65.27 seconds |
| Docker test duration | 82.10 seconds |
| Live isolated demonstration | Passed |
| Demonstration threat score | 70/100 (Critical) |
| Demonstration elapsed time | 3.05 seconds |
| Demonstration file integrity | 30/30 files intact |

Results recorded on December 4, 2026.
These are local verification results, not live CI metrics.
The demonstration elapsed time is not a formal MTTD benchmark.

One nonfatal Starlette dependency deprecation warning remains.

Run the regression suite:

    .venv/bin/python -m pytest -q

## Security Controls

- Simulation-only operation
- Restricted monitoring sandbox
- Non-root Docker containers
- Read-only container root filesystems
- Dropped Linux capabilities
- Network-isolated monitoring service
- Read-only API database access
- Localhost-only API exposure
- Evidence integrity verification components

## Project Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [v1.1.0 Release Validation](docs/RELEASE_VALIDATION_v1.1.0.md)

## Limitations

RDRS is a defensive research and portfolio prototype, not production endpoint protection.

Automatic containment remains disabled.

Response planning, authorization and evidence preservation
are implemented as separately tested components.
Live response planning and automatic authorization claims
are not enabled in the monitor startup pipeline.

Production trust-anchor enrollment, authenticated remote
access, trusted process attribution, response execution
integration and complete crash recovery remain future work.

RDRS is not a replacement for production EDR or antivirus
software. Detection results are behavioral indicators,
not proof of ransomware infection.

Use only disposable sandbox files for testing. Do not execute real ransomware.

## Author

**Muhammed Sinan RP**

Cybersecurity | Detection Engineering | SOC Operations

GitHub: https://github.com/Muhammedsinanrp

## Version

1.1.0 release candidate — Simulation-only defensive prototype.

## License

This project is licensed under the [MIT License](LICENSE).
