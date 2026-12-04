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

The response subsystem contains independently tested
authorization, evidence preservation and execution safety
components.

### Response security components

1. Event observation and provenance capture.
2. Committed event-to-incident binding validation.
3. Authorization repository and lifecycle checks.
4. Read-only response candidate planning.
5. Persistent execution identity validation.
6. Exclusive cross-process execution reservation.
7. Evidence integrity and audit components.

These components do not form an enabled automatic
execution pipeline. Live monitoring does not initiate
response planning or authorization claims.

### Trust boundaries

- Monitoring is restricted to the simulation sandbox.
- The API accesses SQLite through read-only connections.
- The Docker monitor has no external network access.
- Containers run without root privileges.
- Linux capabilities are dropped.
- The API is exposed on localhost only.
- Production execution trust anchors are not enrolled.

### Failure handling

Authorization uncertainty and unresolved execution
reservations are designed to block further execution.
Complete crash recovery and production-grade tamper
resistance are outside the current release scope.

### Release validation

See [Release Validation](RELEASE_VALIDATION_v1.1.0.md)
for recorded regression and live demonstration results.
