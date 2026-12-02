# RDRS System Architecture

## Detection Pipeline

Sandbox filesystem -> Watchdog monitor -> Behavior and entropy analysis -> Alert correlation -> Threat scoring -> Incident manager -> SQLite -> Read-only FastAPI -> SOC dashboard and PDF reports.

## Deployment

The monitor runs without network access. The API uses a read-only data volume and publishes port 8001 on localhost.

## Detection Thresholds

- Rapid modifications: 20
- Mass renames: 10
- Extension changes: 10
- High entropy: 7.5
- CPU spike: 85 percent
- Correlation window: 60 seconds
- Warning score: 40
- Critical score: 70

## Response Architecture

Evidence preservation and authorization components exist, but automatic response execution is disabled.
