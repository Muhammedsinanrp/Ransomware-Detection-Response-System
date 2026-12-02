# Security Policy

## Security Controls

- Simulation-only enforcement
- Restricted filesystem sandbox
- Non-root containers
- Read-only container root filesystems
- Dropped Linux capabilities
- Network-isolated monitor
- Read-only API database access
- Trusted host validation

## Limitations

No production authentication, automatic containment, trusted process attribution or complete response recovery. Do not expose the API publicly or test with real ransomware.

## Reporting

Report vulnerabilities privately to the repository maintainer.
