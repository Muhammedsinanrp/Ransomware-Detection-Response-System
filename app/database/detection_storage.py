"""Transaction-aware storage for simulated detection telemetry."""

import json
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.database.models import Alert, ThreatScore
from app.database.detection_identity import detection_fingerprint
from app.detectors.threat_scorer import ThreatScorer


def _validate_limit(value):
    """Validate a bounded telemetry retention limit."""
    if type(value) is not int or not 1 <= value <= 1000000:
        raise ValueError("Invalid detection retention limit")


def _prune(session, model, max_records):
    """Retain the newest records by insertion order."""
    cutoff = session.scalar(
        select(model.id)
        .order_by(model.id.desc())
        .offset(max_records - 1)
        .limit(1)
    )

    if cutoff is not None:
        session.execute(
            delete(model).where(model.id < cutoff)
        )


def persist_detection(
    session: Session,
    data: dict,
    *,
    incident_id: int | None = None,
    alert_max_records: int = 100000,
    threat_score_max_records: int = 100000,
    fingerprint: str | None = None,
) -> tuple[int, int]:
    """Stage validated correlation telemetry in an existing transaction.

    The caller must validate correlation evidence, enforce replay
    policy, acquire the SQLite write transaction, and commit or
    roll back. This helper does not authorize response actions.
    """
    _validate_limit(alert_max_records)
    _validate_limit(threat_score_max_records)

    if not session.in_transaction():
        raise RuntimeError("Existing transaction required")

    if not isinstance(data, dict):
        raise TypeError("Validated correlation data required")

    if fingerprint is not None:
        if (
            not isinstance(fingerprint, str)
            or len(fingerprint) != 64
            or any(
                char not in "0123456789abcdef"
                for char in fingerprint
            )
        ):
            raise ValueError("Invalid detection fingerprint")

        if fingerprint != detection_fingerprint(data):
            raise ValueError("Detection fingerprint mismatch")

    score = data["score"]
    severity = data["severity"]
    scope = data["scope"]
    scope_key = data["scope_key"]
    timestamp = data["timestamp"]

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Invalid threat score")

    if severity not in ("low", "warning", "critical"):
        raise ValueError("Invalid detection severity")

    if scope not in ("filesystem", "process"):
        raise ValueError("Invalid detection scope")

    if not isinstance(scope_key, str) or not scope_key:
        raise ValueError("Invalid detection scope key")

    identity = json.loads(scope_key)

    if not isinstance(identity, list) or not identity:
        raise ValueError("Invalid detection scope identity")

    if (
        not isinstance(timestamp, datetime)
        or timestamp.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    timestamp = timestamp.astimezone(timezone.utc)

    if incident_id is not None and (
        type(incident_id) is not int
        or not 1 <= incident_id <= 2**63 - 1
    ):
        raise ValueError("Invalid incident identifier")

    evidence = json.loads(data["evidence_json"])

    if not isinstance(evidence, list) or not evidence:
        raise ValueError("Missing validated evidence")

    indicators = []

    for record in evidence:
        alert = record["alert"]

        if alert.get("simulation_mode") is not True:
            raise ValueError("Simulation evidence required")

        indicator = alert["type"]

        if (
            not isinstance(indicator, str)
            or indicator not in ThreatScorer.INDICATOR_GROUPS
            or indicator in indicators
        ):
            raise ValueError("Invalid detection indicator")

        indicators.append(indicator)

    indicators.sort()

    message = (
        f"Simulated {scope} detection; "
        f"score={score}; "
        f"indicators={', '.join(indicators)}"
    )

    alert_record = Alert(
        timestamp=timestamp,
        incident_id=incident_id,
        severity=severity,
        message=message,
        acknowledged=False,
    )

    score_record = ThreatScore(
        fingerprint=fingerprint,
        timestamp=timestamp,
        score=score,
        severity=severity,
        scope=scope,
        scope_key=scope_key,
        incident_id=incident_id,
        indicators_json=json.dumps(
            indicators,
            separators=(",", ":"),
        ),
        simulation_mode=True,
    )

    session.add_all([alert_record, score_record])
    session.flush()

    alert_id = alert_record.id
    score_id = score_record.id

    _prune(session, Alert, alert_max_records)
    _prune(session, ThreatScore, threat_score_max_records)

    return alert_id, score_id


def persist_unique_detection(
    session: Session,
    data: dict,
    *,
    incident_id: int | None = None,
    alert_max_records: int = 100000,
    threat_score_max_records: int = 100000,
) -> tuple[int, int] | None:
    """Stage one unique validated detection observation.

    The caller must hold a SQLite BEGIN IMMEDIATE transaction.
    Duplicate observations return None without inserting records.
    Deduplication applies only to retained fingerprint records.
    """
    _validate_limit(alert_max_records)
    _validate_limit(threat_score_max_records)

    if not session.in_transaction():
        raise RuntimeError("Existing transaction required")

    fingerprint = detection_fingerprint(data)

    existing = session.scalar(
        select(ThreatScore.id).where(
            ThreatScore.fingerprint == fingerprint
        )
    )

    if existing is not None:
        return None

    return persist_detection(
        session,
        data,
        incident_id=incident_id,
        alert_max_records=alert_max_records,
        threat_score_max_records=threat_score_max_records,
        fingerprint=fingerprint,
    )
