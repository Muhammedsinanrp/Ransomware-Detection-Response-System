# RDRS - Ransomware Detection & Response System

## Overview

Python-based defensive cybersecurity platform for detecting simulated ransomware behavior.

## Features

- Real-time filesystem monitoring
- Behavioral and Shannon entropy analysis
- Threat scoring and alert correlation
- SQLite incident storage
- CPU and process telemetry
- FastAPI REST API
- SOC dashboard
- PDF incident reporting
- Hardened Docker deployment

## Docker Quick Start

    sudo docker compose build
    sudo docker compose up -d --wait

Dashboard: http://127.0.0.1:8001

## Testing

    .venv/bin/python -m pytest -q

## Verified Results

- Native regression tests: 2681 passed
- Docker regression tests: 2681 passed
- API integration tests: 35 passed
- Combined API and PDF coverage: 98%
- Simulated critical threat score: 95/100

## Security

Simulation-only monitoring, non-root containers, read-only API database access, network-isolated monitor and localhost-only API access.

## Limitations

Automatic containment is disabled. Production authentication, trusted process attribution and response recovery remain future work. This project is not production endpoint protection.

## Version

1.0.0 - Simulation-only defensive prototype.
