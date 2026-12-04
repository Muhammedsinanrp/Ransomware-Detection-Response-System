# RDRS v1.1.0 Release Validation

## Verification date

December 4, 2026

## Release scope

Simulation-only defensive cybersecurity prototype.

## Regression results

| Environment | Passed | Failed | Duration |
|---|---:|---:|---:|
| Native Kali Linux | 5072 | 0 | 62.98s |
| Isolated Docker | 5072 | 0 | 81.35s |

Total successful test executions: 10144.

The same regression suite was executed in two environments.
This does not represent 10144 unique tests.

## Live isolated demonstration

| Metric | Result |
|---|---|
| Initial incident count | 0 |
| Harmless file modifications | 30 |
| Harmless file renames | 30 |
| Critical incidents | 1 |
| Threat score | 70/100 |
| Incident status | Open |
| Incident scope | Filesystem |
| Correlated event count | 3 |
| Demonstration elapsed time | 3.05 seconds |
| PDF report size | 2553 bytes |
| Demonstration files intact | 30/30 |
| Quarantine | Empty |

The demonstration used disposable text files.
No malware or encryption was executed.

## Verified pipeline

Sandbox filesystem
-> Watchdog monitoring
-> Behavioral analysis
-> Alert correlation
-> Threat scoring
-> SQLite incident persistence
-> Read-only REST API
-> Dashboard endpoint and PDF report

## Docker release candidate

Validated image ID:

    sha256:be200b8d8b3046994d0b5308ef84df7276e565845941e81ad30316afe2b68864

Original candidate tag: rdrs:1.0-rc1

Security controls used during isolated validation:

- Non-root UID/GID 1000:1000
- Read-only container root filesystem
- All Linux capabilities dropped
- No new privileges
- Network isolation
- Temporary test storage
- No production volume mounts

## Resolved verification issues

1. SQLite simulation flags are serialized as integer 1.
   Regression tests preserve this existing API contract.
2. Evidence preservation requires a 1 GiB free-space reserve.
   Increasing test temporary storage from 512 MiB to 2 GiB
   resolved 63 storage-related regression failures without
   reducing application security thresholds.

## Known limitations

- Simulation-only operation.
- Automatic containment disabled.
- Live response planning not enabled.
- Automatic authorization claims not enabled.
- Production trust-anchor enrollment pending.
- Dashboard browser rendering not independently tested.
- Demonstration elapsed time is not a formal MTTD benchmark.
- One Starlette dependency deprecation warning remains.
- Existing deployment has not been upgraded.

## Release status

Release candidate validated locally.
Final version alignment, repository review, commit,
tagging and publication remain pending.


## Final version-aligned regression

Verified on December 4, 2026.

| Environment | Passed | Failed | Duration |
|---|---:|---:|---:|
| Native Kali Linux | 5072 | 0 | 65.27s |
| Isolated Docker | 5072 | 0 | 82.10s |

Application and API version: 1.1.0.

Final candidate image: rdrs:1.1.0-rc1

Final candidate image ID:

    sha256:cfba6d7c24daaf7edc11ea053f3581ef8b0fa96c30b9866eb7889f94ec7f6796

Container user: 1000:1000.

The earlier live demonstration used the preceding
candidate image. The version-aligned candidate
subsequently passed the complete regression suite.

GitHub CI, publication and deployment upgrade
remain pending.
