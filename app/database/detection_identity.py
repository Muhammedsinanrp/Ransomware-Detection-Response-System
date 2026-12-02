"""Deterministic identities for validated detection telemetry."""

import hashlib
import json
from datetime import datetime, timezone


def detection_fingerprint(data: dict) -> str:
    """Fingerprint a validated correlation observation.

    This identity is for telemetry deduplication only.
    It is not trusted event provenance or response authorization.
    """
    if not isinstance(data, dict):
        raise TypeError("Validated detection data required")

    timestamp = data["timestamp"]

    if (
        not isinstance(timestamp, datetime)
        or timestamp.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    score = data["score"]

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Invalid threat score")

    scope = data["scope"]
    severity = data["severity"]

    if scope not in ("filesystem", "process"):
        raise ValueError("Invalid detection scope")

    if severity not in ("low", "warning", "critical"):
        raise ValueError("Invalid detection severity")

    identity = json.loads(data["scope_key"])
    evidence = json.loads(data["evidence_json"])

    if not isinstance(identity, list) or not identity:
        raise ValueError("Invalid scope identity")

    if not isinstance(evidence, list) or not evidence:
        raise ValueError("Missing detection evidence")

    normalized = []

    for record in evidence:
        if not isinstance(record, dict):
            raise ValueError("Invalid evidence record")

        alert = record.get("alert")

        if (
            not isinstance(alert, dict)
            or alert.get("simulation_mode") is not True
        ):
            raise ValueError("Simulation evidence required")

        raw_timestamp = record.get("timestamp")

        if not isinstance(raw_timestamp, str):
            raise ValueError("Invalid evidence timestamp")

        observed = datetime.fromisoformat(raw_timestamp)

        if observed.utcoffset() is None:
            raise ValueError("Timezone-aware evidence required")

        normalized.append({
            "timestamp": observed.astimezone(
                timezone.utc
            ).isoformat(),
            "alert": alert,
        })

    def canonical(value):
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )

    normalized.sort(key=canonical)

    payload = {
        "identity_version": 1,
        "simulation_mode": True,
        "scope": scope,
        "scope_identity": identity,
        "timestamp": timestamp.astimezone(
            timezone.utc
        ).isoformat(),
        "score": score,
        "severity": severity,
        "evidence": normalized,
    }

    return hashlib.sha256(
        canonical(payload).encode("utf-8")
    ).hexdigest()
