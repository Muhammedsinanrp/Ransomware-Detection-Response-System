"""Simulation-only incident management for RDRS."""

import json
import math
from datetime import datetime, timezone
from copy import deepcopy

from sqlalchemy import select, text

from app.database.connection import create_session_factory
from app.database.models import (
    Incident, DetectionReceipt, DetectionPending,
)
from app.database.detection_identity import detection_fingerprint
from app.database.detection_receipt_storage import (
    stage_detection_receipt,
)
from app.database.detection_receipt_retention import (
    prune_detection_receipts,
)
from app.database.detection_storage import persist_unique_detection
from app.detectors.alert_correlator import AlertCorrelator
from app.detectors.threat_scorer import ThreatScorer


class IncidentManager:
    """Persist and consolidate validated correlated alerts."""

    def __init__(self, config, engine):
        if config.app.simulation_mode is not True:
            raise ValueError("Simulation mode required")

        if engine.dialect.name != "sqlite":
            raise ValueError("SQLite engine required")

        self.scorer = ThreatScorer(config)
        self.validator = AlertCorrelator(config)
        self.thresholds = config.thresholds.model_dump()
        self.window_seconds = config.monitoring.window_seconds
        self.session_factory = create_session_factory(engine)
        self.alert_max_records = config.telemetry.alert_max_records
        self.threat_score_max_records = (
            config.telemetry.threat_score_max_records
        )
        self.receipt_max_records = (
            config.telemetry.receipt_max_records
        )

    @staticmethod
    def _utc(value):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @staticmethod
    def _json(value):
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

    @staticmethod
    def _strict_integer(value, field, minimum=0):
        """Reject Boolean, float and string counters."""
        if type(value) is not int or value < minimum:
            raise ValueError(f"Invalid integer field: {field}")
        return value

    @staticmethod
    def _finite_number(value, field, minimum=0, maximum=None):
        """Validate finite numeric measurements."""
        if type(value) not in (int, float):
            raise ValueError(f"Invalid numeric field: {field}")

        try:
            finite = math.isfinite(value)
        except OverflowError:
            finite = False

        if not finite or value < minimum:
            raise ValueError(f"Invalid numeric field: {field}")

        if maximum is not None and value > maximum:
            raise ValueError(f"Numeric field exceeds limit: {field}")

        return value

    def _validate_measurement(self, alert, field, threshold_key,
                              maximum=None, precision=2):
        """Validate a rounded detector measurement."""
        measurement = self._finite_number(
            alert.get(field),
            field,
            maximum=maximum,
        )

        threshold = self._finite_number(
            alert.get("threshold"),
            "threshold",
            maximum=maximum,
        )

        configured = self.thresholds[threshold_key]

        if configured <= 0 or threshold != configured:
            raise ValueError(f"Detector threshold mismatch: {field}")

        if alert.get("detected") is not True:
            raise ValueError(f"Detection not confirmed: {field}")

        # Detectors compare raw measurements before rounding.
        if measurement < round(configured, precision):
            raise ValueError(f"Measurement below threshold: {field}")

    def _validate_alert(self, alert):
        """Validate the actual detector evidence contract."""
        kind = alert["type"]

        behavior_fields = {
            "rapid_modifications": (
                "modifications", "rapid_modifications"
            ),
            "mass_renames": (
                "renames", "mass_renames"
            ),
            "mass_extension_changes": (
                "extension_changes", "extension_changes"
            ),
        }

        if kind in behavior_fields:
            counters = {
                field: self._strict_integer(
                    alert.get(field), field
                )
                for field in (
                    "total_events",
                    "modifications",
                    "renames",
                    "extension_changes",
                )
            }

            if (
                counters["modifications"] + counters["renames"]
                > counters["total_events"]
            ):
                raise ValueError("Inconsistent total event count")

            if counters["extension_changes"] > counters["renames"]:
                raise ValueError("Extension changes exceed renames")

            if "destination_path" not in alert:
                raise ValueError("Missing destination path field")

            field, threshold_key = behavior_fields[kind]

            if counters[field] < self.thresholds[threshold_key]:
                raise ValueError(f"Behavior below threshold: {field}")

        elif kind == "high_entropy":
            self._validate_measurement(
                alert,
                "entropy",
                "high_entropy",
                maximum=8,
                precision=4,
            )

        elif kind == "cpu_spike":
            self._validate_measurement(
                alert,
                "cpu_percent",
                "cpu_spike_percent",
                precision=2,
            )

            self._strict_integer(
                alert.get("pid"), "pid", minimum=1
            )

            created = self._finite_number(
                alert.get("create_time"), "create_time"
            )

            if created <= 0:
                raise ValueError("Invalid process creation time")

            for field in ("process_name", "executable"):
                if field not in alert:
                    raise ValueError(f"Missing process field: {field}")

                value = alert[field]

                if value is not None and not isinstance(value, str):
                    raise ValueError(f"Invalid process field: {field}")

            if "memory_percent" not in alert:
                raise ValueError("Missing memory percentage field")

            memory = alert["memory_percent"]

            if memory is not None:
                self._finite_number(
                    memory,
                    "memory_percent",
                    maximum=100,
                )

    def _validate_scope_identity(self, incoming, scope):
        """Validate scope identity without Boolean coercion."""
        if type(incoming) is not list:
            raise ValueError("Scope identity must be a list")

        if scope[0] == "filesystem":
            if (
                len(incoming) != 1
                or type(incoming[0]) is not str
                or incoming[0] != scope[1]
            ):
                raise ValueError("Filesystem scope identity mismatch")

        elif scope[0] == "process":
            if len(incoming) != 2:
                raise ValueError("Invalid process scope length")

            pid = self._strict_integer(
                incoming[0], "scope PID", minimum=1
            )

            created = self._finite_number(
                incoming[1], "scope creation time"
            )

            if (
                created <= 0
                or pid != scope[1]
                or created != scope[2]
            ):
                raise ValueError("Process scope identity mismatch")

    def _validate(self, result):
        if not isinstance(result, dict):
            raise TypeError("Correlation result must be a dictionary")

        result = deepcopy(result)

        if result.get("simulation_mode") is not True:
            raise ValueError("Simulation mode required")

        if result.get("process_attributed") is not False:
            raise ValueError("Process attribution is not supported")

        window = self._strict_integer(
            result.get("window_seconds"),
            "window_seconds",
            minimum=1,
        )

        if window != self.window_seconds:
            raise ValueError("Correlation window mismatch")

        evidence = result.get("evidence")

        if not isinstance(evidence, list) or not evidence:
            raise ValueError("Missing correlation evidence")

        evidence_count = self._strict_integer(
            result.get("evidence_count"),
            "evidence_count",
            minimum=1,
        )

        if evidence_count != len(evidence):
            raise ValueError("Evidence count mismatch")

        scope = None
        indicators = set()
        records = []
        timestamps = []

        for record in evidence:
            if not isinstance(record, dict):
                raise ValueError("Invalid evidence record")

            alert = record.get("alert")
            try:
                current_scope = self.validator._scope(alert)
            except OverflowError as error:
                raise ValueError(
                    "Invalid numeric scope identity"
                ) from error

            self._validate_alert(alert)

            if scope is None:
                scope = current_scope
            elif scope != current_scope:
                raise ValueError("Mixed correlation scopes")

            kind = alert["type"]

            if kind in indicators:
                raise ValueError("Duplicate evidence indicator")

            indicators.add(kind)

            raw_timestamp = record.get("timestamp")

            if not isinstance(raw_timestamp, str):
                raise ValueError("Invalid evidence timestamp")

            timestamp = datetime.fromisoformat(raw_timestamp)

            if timestamp.utcoffset() is None:
                raise ValueError("Timezone-aware timestamp required")

            timestamp = timestamp.astimezone(timezone.utc)
            timestamps.append(timestamp)

            records.append({
                "timestamp": timestamp.isoformat(),
                "alert": alert,
            })

        latest = max(timestamps)

        if any(
            (latest - timestamp).total_seconds()
            >= self.window_seconds
            for timestamp in timestamps
        ):
            raise ValueError("Expired correlation evidence")

        scope_id = list(scope[1:])

        if scope[0] == "process":
            scope_id[1] = float(scope_id[1])

        if result.get("scope") != scope[0]:
            raise ValueError("Scope mismatch")

        self._validate_scope_identity(
            result.get("scope_id"), scope
        )

        calculated = self.scorer.calculate(indicators)

        for key, value in calculated.items():
            if self._json(result.get(key)) != self._json(value):
                raise ValueError(f"Invalid correlation field: {key}")

        records.sort(key=lambda item: item["alert"]["type"])

        return {
            "scope": scope[0],
            "scope_key": self._json(scope_id),
            "timestamp": latest,
            "severity": calculated["severity"],
            "score": calculated["threat_score"],
            "evidence_json": self._json(records),
        }

    def _merge_same_timestamp(self, incident, data):
        """Merge compatible evidence without losing escalation."""
        existing = {
            record["alert"]["type"]: record
            for record in json.loads(incident.evidence_json)
        }

        incoming = {
            record["alert"]["type"]: record
            for record in json.loads(data["evidence_json"])
        }

        merged = dict(existing)
        changed = False

        for kind, record in incoming.items():
            previous = existing.get(kind)

            if previous is None:
                merged[kind] = record
                changed = True
                continue

            if self._json(previous) != self._json(record):
                return "ignored_same_timestamp"

        if not changed:
            return "ignored_duplicate"

        records = [
            merged[kind]
            for kind in sorted(merged)
        ]

        latest = data["timestamp"]

        for record in records:
            timestamp = datetime.fromisoformat(
                record["timestamp"]
            )

            age = (latest - timestamp).total_seconds()

            if not 0 <= age < self.window_seconds:
                return "ignored_same_timestamp"

        calculated = self.scorer.calculate(
            merged.keys()
        )

        data["score"] = calculated["threat_score"]
        data["severity"] = calculated["severity"]
        data["evidence_json"] = self._json(records)

        return "updated"

    @staticmethod
    def _response(action, incident=None):
        return {
            "action": action,
            "incident_id": incident.id if incident else None,
            "severity": incident.severity if incident else None,
            "threat_score": incident.threat_score if incident else None,
            "event_count": incident.event_count if incident else 0,
            "simulation_mode": True,
        }

    def _persist_detection(self, session, data, incident_id=None):
        """Stage telemetry within the incident write transaction."""
        return persist_unique_detection(
            session,
            data,
            incident_id=incident_id,
            alert_max_records=self.alert_max_records,
            threat_score_max_records=self.threat_score_max_records,
        )

    def _persist_with_receipt(
        self, session, data, incoming_fingerprint,
        incident_id=None,
    ):
        """Stage detection telemetry and receipt atomically."""
        effective_fingerprint = detection_fingerprint(data)

        self._persist_detection(
            session, data, incident_id=incident_id
        )

        receipt = stage_detection_receipt(
            session,
            incoming_fingerprint,
            effective_fingerprint,
            incident_id=incident_id,
        )

        prune_detection_receipts(
            session,
            self.receipt_max_records,
            protected_fingerprint=incoming_fingerprint,
        )

        return receipt

    def _receipt_replay_response(
        self, session, receipt, data, incident, elapsed,
    ):
        """Preserve stale classification before receipt replay."""
        if receipt.simulation_mode is not True:
            raise RuntimeError("Invalid detection receipt")

        linked = None

        if receipt.incident_id is not None:
            linked = session.get(
                Incident, receipt.incident_id
            )

            if (
                linked is None
                or linked.simulation_mode is not True
                or linked.scope != data["scope"]
                or linked.scope_key != data["scope_key"]
            ):
                raise RuntimeError("Receipt incident mismatch")

        is_low = data["severity"] == "low"

        if elapsed is not None and elapsed < 0:
            if is_low:
                return self._response("skipped_low")

            return self._response(
                "ignored_stale", incident
            )

        if is_low and (
            incident is None
            or incident.status != "open"
            or elapsed != 0
        ):
            return self._response("skipped_low")

        if linked is None:
            return self._response("skipped_low")

        return self._response(
            "ignored_duplicate", linked
        )

    def process(self, result):
        """Validate and persist one correlated alert."""

        data = self._validate(result)
        incoming_fingerprint = detection_fingerprint(data)

        with self.session_factory() as session:
            try:
                session.execute(text("BEGIN IMMEDIATE"))

                response, commit_required = (
                    self._process_transaction(
                        session, data, incoming_fingerprint
                    )
                )

                if commit_required:
                    session.commit()
                else:
                    session.rollback()

                return response

            except Exception:
                session.rollback()
                raise


    def process_atomic(self, result):
        """Process a detection in one SQLite write transaction.

        Historical pending identities require separate
        reconciliation. No new pending identity is created.
        This method does not authorize response actions.
        """
        data = self._validate(result)
        fingerprint = detection_fingerprint(data)

        with self.session_factory() as session:
            try:
                session.execute(text("BEGIN IMMEDIATE"))

                pending = session.get(DetectionPending, 1)

                if pending is not None:
                    raise RuntimeError(
                        "Unresolved historical detection persistence"
                    )

                response, commit_required = (
                    self._process_transaction(
                        session, data, fingerprint
                    )
                )

                if commit_required:
                    session.commit()
                else:
                    session.rollback()

                return response

            except BaseException:
                session.rollback()
                raise

    def _process_transaction(
        self, session, data, incoming_fingerprint
    ):
        """Stage a detection in the caller's write transaction.

        Return the response and whether staged changes
        require a commit. The caller owns transaction
        completion.
        """
        if not session.in_transaction():
            raise RuntimeError("Existing transaction required")

        is_low = data["severity"] == "low"

        statement = (
            select(Incident)
            .where(
                Incident.scope == data["scope"],
                Incident.scope_key == data["scope_key"],
                Incident.simulation_mode.is_(True),
            )
            .order_by(
                Incident.last_seen.desc(),
                Incident.id.desc(),
            )
            .limit(1)
        )

        incident = session.scalars(statement).first()
        now = data["timestamp"]
        elapsed = None

        if incident is not None and incident.last_seen is not None:
            previous = self._utc(incident.last_seen)
            elapsed = (now - previous).total_seconds()

        receipt = session.get(
            DetectionReceipt, incoming_fingerprint
        )

        if receipt is not None:
            response = self._receipt_replay_response(
                session, receipt, data, incident, elapsed
            )
            commit_required = False
            return response, commit_required

        if incident is not None and incident.last_seen is not None:

            if is_low and (
                elapsed != 0
                or incident.status != "open"
            ):
                response = self._response("skipped_low")

                if elapsed < 0:
                    commit_required = False
                else:
                    self._persist_with_receipt(
                        session, data, incoming_fingerprint
                    )
                    commit_required = True

                return response, commit_required

            if elapsed < 0:
                response = self._response(
                    "ignored_stale", incident
                )
                commit_required = False
                return response, commit_required

            if elapsed == 0:
                if incident.status != "open":
                    action = (
                        "ignored_duplicate"
                        if incident.evidence_json == data["evidence_json"]
                        else "ignored_same_timestamp"
                    )
                else:
                    action = self._merge_same_timestamp(
                        incident, data
                    )

                if action != "updated":
                    response = self._response(
                        action, incident
                    )
                    commit_required = False
                    return response, commit_required

        if is_low and (
            incident is None
            or incident.status != "open"
            or elapsed != 0
        ):
            response = self._response("skipped_low")
            self._persist_with_receipt(
                session, data, incoming_fingerprint
            )
            commit_required = True
            return response, commit_required

        active = (
            incident is not None
            and incident.status == "open"
            and elapsed is not None
            and 0 <= elapsed < self.window_seconds
        )

        if active:
            incident.threat_score = max(
                incident.threat_score,
                data["score"],
            )

            incident.severity = self.scorer.classify(
                incident.threat_score
            )

            incident.last_seen = now
            incident.evidence_json = data["evidence_json"]
            incident.event_count += 1

            incident.description = (
                f"Simulated {incident.scope} incident; "
                f"peak score={incident.threat_score}"
            )

            action = "updated"

        else:
            incident = Incident(
                timestamp=now,
                last_seen=now,
                severity=data["severity"],
                threat_score=data["score"],
                description=(
                    f"Simulated {data['scope']} incident; "
                    f"peak score={data['score']}"
                ),
                status="open",
                simulation_mode=True,
                scope=data["scope"],
                scope_key=data["scope_key"],
                evidence_json=data["evidence_json"],
                event_count=1,
            )

            session.add(incident)
            action = "created"

        session.flush()

        self._persist_with_receipt(
            session,
            data,
            incoming_fingerprint,
            incident_id=incident.id,
        )

        response = self._response(action, incident)
        commit_required = True

        return response, commit_required
