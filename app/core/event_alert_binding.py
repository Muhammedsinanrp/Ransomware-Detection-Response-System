"""Immutable simulation-only event and alert identity records."""

from dataclasses import dataclass, fields
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import ClassVar
from uuid import UUID
import json

from app.core.event_provenance import (
    EventObservation,
    EventProvenanceError,
)


class EventAlertBindingError(EventProvenanceError):
    """Reject invalid event and alert identity bindings."""


@dataclass(frozen=True, slots=True)
class EventAlertBinding:
    """Represent a validated immutable alert snapshot.

    This record provides consistency checks, not authentication
    or authorization to collect evidence.
    """

    ALLOWED_ALERT_TYPES: ClassVar[frozenset[str]] = frozenset({
        "rapid_modifications",
        "mass_renames",
        "mass_extension_changes",
    })

    MAX_ALERT_BYTES: ClassVar[int] = 32768
    MAX_CORRELATION_DELAY: ClassVar[timedelta] = timedelta(
        seconds=5
    )

    binding_id: UUID
    observation: EventObservation
    alert_type: str
    alert_json: str
    alert_sha256: str
    correlated_at: datetime
    simulation_mode: bool

    @staticmethod
    def _canonical_json(value):
        try:
            return json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
        except (
            ValueError,
            TypeError,
            OverflowError,
            RecursionError,
        ) as error:
            raise EventAlertBindingError(
                "Invalid alert serialization"
            ) from error

    @staticmethod
    def _unique_object(pairs):
        result = {}

        for key, value in pairs:
            if key in result:
                raise EventAlertBindingError(
                    "Duplicate alert JSON key"
                )

            result[key] = value

        return result

    def _validate_observation(self):
        if type(self.observation) is not EventObservation:
            raise EventAlertBindingError(
                "Valid event observation required"
            )

        if (
            type(self.observation.observed_at) is not datetime
            or self.observation.observed_at.tzinfo is not timezone.utc
        ):
            raise EventAlertBindingError(
                "Observation timestamp must use UTC"
            )

        try:
            snapshot = EventObservation(**{
                field.name: getattr(self.observation, field.name)
                for field in fields(EventObservation)
            })
        except (
            EventProvenanceError,
            TypeError,
            ValueError,
            AttributeError,
            OverflowError,
        ) as error:
            raise EventAlertBindingError(
                "Invalid observation identity"
            ) from error

        object.__setattr__(
            self,
            "observation",
            snapshot,
        )

    def _validate_timestamp(self):
        if (
            type(self.correlated_at) is not datetime
            or self.correlated_at.tzinfo is not timezone.utc
        ):
            raise EventAlertBindingError(
                "Correlation timestamp must use UTC"
            )

        delay = (
            self.correlated_at
            - self.observation.observed_at
        )

        if (
            delay < timedelta(0)
            or delay > self.MAX_CORRELATION_DELAY
        ):
            raise EventAlertBindingError(
                "Correlation timestamp outside observation window"
            )

    def _validate_alert_snapshot(self):
        if (
            type(self.alert_type) is not str
            or self.alert_type not in self.ALLOWED_ALERT_TYPES
        ):
            raise EventAlertBindingError(
                "Unsupported binding alert type"
            )

        if (
            type(self.alert_json) is not str
            or not self.alert_json
            or len(self.alert_json) > self.MAX_ALERT_BYTES
            or not self.alert_json.isascii()
        ):
            raise EventAlertBindingError(
                "Invalid alert snapshot size or encoding"
            )

        try:
            alert = json.loads(
                self.alert_json,
                object_pairs_hook=self._unique_object,
            )
        except (
            ValueError,
            TypeError,
            RecursionError,
        ) as error:
            raise EventAlertBindingError(
                "Invalid alert snapshot JSON"
            ) from error

        if type(alert) is not dict:
            raise EventAlertBindingError(
                "Alert snapshot must be an object"
            )

        if alert.get("simulation_mode") is not True:
            raise EventAlertBindingError(
                "Alert simulation mode required"
            )

        if (
            type(alert.get("type")) is not str
            or alert["type"] != self.alert_type
        ):
            raise EventAlertBindingError(
                "Alert snapshot type mismatch"
            )

        if self._canonical_json(alert) != self.alert_json:
            raise EventAlertBindingError(
                "Noncanonical alert snapshot"
            )

        expected_digest = sha256(
            self.alert_json.encode("ascii")
        ).hexdigest()

        if (
            type(self.alert_sha256) is not str
            or self.alert_sha256 != expected_digest
        ):
            raise EventAlertBindingError(
                "Alert snapshot digest mismatch"
            )

    def __post_init__(self):
        if self.simulation_mode is not True:
            raise EventAlertBindingError(
                "Simulation mode required"
            )

        if (
            type(self.binding_id) is not UUID
            or self.binding_id.version != 4
        ):
            raise EventAlertBindingError(
                "Binding requires a UUID version 4"
            )

        self._validate_observation()
        self._validate_timestamp()
        self._validate_alert_snapshot()

    def alert_snapshot(self):
        """Return an independent decoded alert dictionary."""

        return json.loads(self.alert_json)



class EventAlertBindingValidator:
    """Validate behavior alert consistency without authorizing response."""

    REQUIRED_ALERT_FIELDS = frozenset({
        "type",
        "file_path",
        "destination_path",
        "total_events",
        "modifications",
        "renames",
        "extension_changes",
        "simulation_mode",
    })

    COUNTER_FIELDS = (
        "total_events",
        "modifications",
        "renames",
        "extension_changes",
    )

    def __init__(self, config):
        from pathlib import Path

        self.config = config
        self._root = Path.cwd().resolve()
        self._validate_configuration()

    def _validate_configuration(self):
        if self.config.app.simulation_mode is not True:
            raise EventAlertBindingError(
                "Simulation mode required"
            )

        if self.config.monitoring.directories != ["data/sandbox"]:
            raise EventAlertBindingError(
                "Invalid binding monitoring scope"
            )

        if self.config.storage.quarantine != "data/quarantine":
            raise EventAlertBindingError(
                "Invalid binding quarantine scope"
            )

        thresholds = {
            "rapid_modifications": (
                "modifications",
                self.config.thresholds.rapid_modifications,
            ),
            "mass_renames": (
                "renames",
                self.config.thresholds.mass_renames,
            ),
            "mass_extension_changes": (
                "extension_changes",
                self.config.thresholds.extension_changes,
            ),
        }

        for _, threshold in thresholds.values():
            if type(threshold) is not int or threshold <= 0:
                raise EventAlertBindingError(
                    "Invalid behavior threshold"
                )

        return thresholds

    def _normalize_alert_path(self, value):
        from pathlib import PurePosixPath

        if (
            type(value) is not str
            or not value
            or len(value) > EventObservation.MAX_PATH_LENGTH
            or any(
                ord(character) < 32
                or 127 <= ord(character) <= 159
                or 0xD800 <= ord(character) <= 0xDFFF
                for character in value
            )
        ):
            raise EventAlertBindingError(
                "Invalid binding alert path"
            )

        path = PurePosixPath(value)

        if str(path) != value or ".." in path.parts:
            raise EventAlertBindingError(
                "Noncanonical binding alert path"
            )

        if path.is_absolute():
            project_root = PurePosixPath(
                self._root.as_posix()
            )

            if not path.is_relative_to(project_root):
                raise EventAlertBindingError(
                    "Binding alert path outside project"
                )

            path = path.relative_to(project_root)

        try:
            return EventObservation._validate_path(
                path.as_posix()
            )

        except EventProvenanceError as error:
            raise EventAlertBindingError(
                "Invalid binding sandbox path"
            ) from error

    def _validate_paths(self, observation, alert):
        source = self._normalize_alert_path(
            alert["file_path"]
        )

        if source != observation.source_relative_path:
            raise EventAlertBindingError(
                "Alert source observation mismatch"
            )

        destination = alert["destination_path"]

        if observation.event_type == "moved":
            normalized = self._normalize_alert_path(
                destination
            )

            if normalized != observation.destination_relative_path:
                raise EventAlertBindingError(
                    "Alert destination observation mismatch"
                )

        elif destination is not None:
            raise EventAlertBindingError(
                "Unexpected binding alert destination"
            )

    def _validate_counters(
        self,
        observation,
        alert,
        thresholds,
    ):
        for field in self.COUNTER_FIELDS:
            value = alert[field]

            if type(value) is not int or value < 0:
                raise EventAlertBindingError(
                    "Invalid behavior counter: " + field
                )

        total = alert["total_events"]
        modifications = alert["modifications"]
        renames = alert["renames"]
        extensions = alert["extension_changes"]

        if (
            total < 1
            or modifications + renames > total
            or extensions > renames
        ):
            raise EventAlertBindingError(
                "Inconsistent behavior counters"
            )

        if (
            observation.event_type == "modified"
            and modifications < 1
        ):
            raise EventAlertBindingError(
                "Current modification missing from counters"
            )

        if (
            observation.event_type == "moved"
            and renames < 1
        ):
            raise EventAlertBindingError(
                "Current rename missing from counters"
            )

        if (
            observation.event_type == "created"
            and modifications + renames >= total
        ):
            raise EventAlertBindingError(
                "Current creation missing from counters"
            )

        field, threshold = thresholds[alert["type"]]

        if alert[field] < threshold:
            raise EventAlertBindingError(
                "Behavior alert threshold not satisfied"
            )

    def validate(self, binding):
        """Return a revalidated binding or reject inconsistent data."""

        thresholds = self._validate_configuration()

        if type(binding) is not EventAlertBinding:
            raise EventAlertBindingError(
                "Valid event-alert binding required"
            )

        try:
            snapshot = EventAlertBinding(**{
                field.name: getattr(binding, field.name)
                for field in fields(EventAlertBinding)
            })

        except (
            EventProvenanceError,
            AttributeError,
            TypeError,
            ValueError,
            OverflowError,
        ) as error:
            raise EventAlertBindingError(
                "Invalid binding identity"
            ) from error

        alert = snapshot.alert_snapshot()

        if set(alert) != self.REQUIRED_ALERT_FIELDS:
            raise EventAlertBindingError(
                "Invalid behavior alert schema"
            )

        self._validate_paths(
            snapshot.observation,
            alert,
        )

        self._validate_counters(
            snapshot.observation,
            alert,
            thresholds,
        )

        if self._validate_configuration() != thresholds:
            raise EventAlertBindingError(
                "Binding thresholds changed during validation"
            )

        return snapshot

    def bind(
        self,
        observation,
        alert,
        *,
        correlated_at,
    ):
        """Create a validated immutable behavior alert binding."""

        from uuid import uuid4

        self._validate_configuration()

        if (
            type(alert) is not dict
            or set(alert) != self.REQUIRED_ALERT_FIELDS
        ):
            raise EventAlertBindingError(
                "Invalid behavior alert schema"
            )

        for field in self.COUNTER_FIELDS:
            if type(alert[field]) is not int:
                raise EventAlertBindingError(
                    "Invalid behavior counter: " + field
                )

        for field in ("type", "file_path"):
            if type(alert[field]) is not str:
                raise EventAlertBindingError(
                    "Invalid behavior alert field: " + field
                )

        destination = alert["destination_path"]

        if (
            destination is not None
            and type(destination) is not str
        ):
            raise EventAlertBindingError(
                "Invalid behavior destination"
            )

        if alert["simulation_mode"] is not True:
            raise EventAlertBindingError(
                "Alert simulation mode required"
            )

        serialized = EventAlertBinding._canonical_json(
            alert
        )

        binding = EventAlertBinding(
            binding_id=uuid4(),
            observation=observation,
            alert_type=alert["type"],
            alert_json=serialized,
            alert_sha256=sha256(
                serialized.encode("ascii")
            ).hexdigest(),
            correlated_at=correlated_at,
            simulation_mode=True,
        )

        return self.validate(binding)


    def validate_correlation(self, binding, correlation_result):
        """Verify current evidence consistency without authorizing response."""

        from datetime import datetime, timezone, timedelta
        from app.detectors.threat_scorer import ThreatScorer
        from app.detectors.aggregate_entropy_validation import (
            validate_aggregate_entropy,
        )

        thresholds = self._validate_configuration()
        snapshot = self.validate(binding)

        window = self.config.monitoring.window_seconds

        if type(window) is not int or window != 60:
            raise EventAlertBindingError(
                "Invalid correlation window"
            )

        if type(correlation_result) is not dict:
            raise EventAlertBindingError(
                "Invalid correlation result"
            )

        required = {
            "threat_score",
            "raw_score",
            "severity",
            "indicators",
            "score_breakdown",
            "simulation_mode",
            "scope",
            "scope_id",
            "window_seconds",
            "evidence_count",
            "evidence",
            "process_attributed",
        }

        if set(correlation_result) != required:
            raise EventAlertBindingError(
                "Invalid correlation result schema"
            )

        if (
            correlation_result["simulation_mode"] is not True
            or correlation_result["process_attributed"] is not False
            or correlation_result["scope"] != "filesystem"
        ):
            raise EventAlertBindingError(
                "Invalid filesystem correlation scope"
            )

        scope_id = correlation_result["scope_id"]

        if (
            type(scope_id) is not list
            or len(scope_id) != 1
            or type(scope_id[0]) is not str
            or scope_id[0] != str(self._root / "data/sandbox")
        ):
            raise EventAlertBindingError(
                "Correlation sandbox scope mismatch"
            )

        if (
            type(correlation_result["window_seconds"]) is not int
            or correlation_result["window_seconds"] != window
        ):
            raise EventAlertBindingError(
                "Correlation window mismatch"
            )

        records = correlation_result["evidence"]
        count = correlation_result["evidence_count"]

        if (
            type(records) is not list
            or not 1 <= len(records) <= 5
            or type(count) is not int
            or count != len(records)
        ):
            raise EventAlertBindingError(
                "Invalid correlation evidence count"
            )

        supported = self.REQUIRED_ALERT_FIELDS
        allowed_types = (
            EventAlertBinding.ALLOWED_ALERT_TYPES
            | {"high_entropy", "average_high_entropy"}
        )

        seen = set()
        matched = False
        current = snapshot.correlated_at

        for record in records:
            if (
                type(record) is not dict
                or set(record) != {"timestamp", "alert"}
            ):
                raise EventAlertBindingError(
                    "Invalid correlation evidence record"
                )

            raw_timestamp = record["timestamp"]

            if (
                type(raw_timestamp) is not str
                or len(raw_timestamp) > 64
            ):
                raise EventAlertBindingError(
                    "Invalid correlation evidence timestamp"
                )

            try:
                timestamp = datetime.fromisoformat(
                    raw_timestamp
                )

                if (
                    timestamp.tzinfo is None
                    or timestamp.utcoffset() != timedelta(0)
                    or timestamp.isoformat() != raw_timestamp
                ):
                    raise ValueError(
                        "Noncanonical UTC timestamp"
                    )

                timestamp = timestamp.astimezone(
                    timezone.utc
                )

                age = current - timestamp

            except (
                ValueError,
                TypeError,
                OverflowError,
            ) as error:
                raise EventAlertBindingError(
                    "Invalid correlation evidence timestamp"
                ) from error

            if (
                age < timedelta(0)
                or age >= timedelta(seconds=window)
            ):
                raise EventAlertBindingError(
                    "Correlation evidence outside current window"
                )

            alert = record["alert"]

            if (
                type(alert) is not dict
                or alert.get("simulation_mode") is not True
            ):
                raise EventAlertBindingError(
                    "Invalid correlation evidence alert"
                )

            kind = alert.get("type")

            if (
                type(kind) is not str
                or kind not in allowed_types
                or kind in seen
            ):
                raise EventAlertBindingError(
                    "Invalid or duplicate evidence type"
                )

            seen.add(kind)

            if kind in EventAlertBinding.ALLOWED_ALERT_TYPES:
                if set(alert) != supported:
                    raise EventAlertBindingError(
                        "Invalid behavior evidence schema"
                    )

            if kind == "average_high_entropy":
                try:
                    validate_aggregate_entropy(
                        alert,
                        self.config,
                    )
                except (
                    ValueError,
                    TypeError,
                    OverflowError,
                ) as error:
                    raise EventAlertBindingError(
                        "Invalid aggregate entropy evidence"
                    ) from error

            if kind != snapshot.alert_type:
                continue

            if raw_timestamp != current.isoformat():
                raise EventAlertBindingError(
                    "Current evidence timestamp mismatch"
                )

            try:
                canonical = EventAlertBinding._canonical_json(
                    alert
                )

                digest_value = sha256(
                    canonical.encode("ascii")
                ).hexdigest()

            except (
                ValueError,
                TypeError,
                OverflowError,
                UnicodeError,
            ) as error:
                raise EventAlertBindingError(
                    "Invalid current evidence snapshot"
                ) from error

            if (
                canonical != snapshot.alert_json
                or digest_value != snapshot.alert_sha256
            ):
                raise EventAlertBindingError(
                    "Current evidence identity mismatch"
                )

            matched = True

        if not matched:
            raise EventAlertBindingError(
                "Current bound alert missing from evidence"
            )

        calculated = ThreatScorer(
            self.config
        ).calculate(seen)

        for field in (
            "threat_score",
            "raw_score",
            "severity",
            "indicators",
            "score_breakdown",
            "simulation_mode",
        ):
            try:
                actual_json = EventAlertBinding._canonical_json(
                    correlation_result[field]
                )
                expected_json = EventAlertBinding._canonical_json(
                    calculated[field]
                )

            except (
                ValueError,
                TypeError,
                OverflowError,
                UnicodeError,
            ) as error:
                raise EventAlertBindingError(
                    "Invalid correlation score field"
                ) from error

            if actual_json != expected_json:
                raise EventAlertBindingError(
                    "Correlation score mismatch: " + field
                )

        if (
            self._validate_configuration() != thresholds
            or self.config.monitoring.window_seconds != window
        ):
            raise EventAlertBindingError(
                "Configuration changed during correlation validation"
            )

        return snapshot

    def validate_committed_incident(
        self,
        binding,
        correlation_result,
        incident_response,
        *,
        coordinator,
    ):
        """Verify committed current evidence without authorizing copying."""

        return self._validate_committed_incident(
            binding,
            correlation_result,
            incident_response,
            coordinator=coordinator,
            session=None,
        )

    def _validate_committed_incident_in_session(
        self,
        binding,
        correlation_result,
        incident_response,
        *,
        coordinator,
        session,
    ):
        """Validate association inside a caller-owned transaction."""

        if session is None:
            raise EventAlertBindingError(
                "Database session required"
            )

        return self._validate_committed_incident(
            binding,
            correlation_result,
            incident_response,
            coordinator=coordinator,
            session=session,
        )

    def _validate_committed_incident(
        self,
        binding,
        correlation_result,
        incident_response,
        *,
        coordinator,
        session,
    ):
        """Shared validation without granting response permission."""

        from copy import deepcopy
        from sqlalchemy.exc import SQLAlchemyError
        from app.core.response_coordinator import ResponseCoordinator
        from app.core.response_manager import ResponseSecurityError

        thresholds = self._validate_configuration()

        if type(coordinator) is not ResponseCoordinator:
            raise EventAlertBindingError(
                "Valid response coordinator required"
            )

        if (
            coordinator.root != self._root
            or coordinator.config is not self.config
            or self.config.storage.database != "data/rdrs.db"
        ):
            raise EventAlertBindingError(
                "Coordinator configuration or scope mismatch"
            )

        if type(correlation_result) is not dict:
            raise EventAlertBindingError(
                "Invalid correlation result"
            )

        if type(incident_response) is not dict:
            raise EventAlertBindingError(
                "Invalid incident response"
            )

        correlation = deepcopy(correlation_result)
        response = deepcopy(incident_response)

        snapshot = self.validate_correlation(
            binding,
            correlation,
        )

        if correlation["severity"] != "critical":
            raise EventAlertBindingError(
                "Current correlation must be critical"
            )

        required = {
            "action",
            "incident_id",
            "severity",
            "threat_score",
            "event_count",
            "simulation_mode",
        }

        if set(response) != required:
            raise EventAlertBindingError(
                "Invalid incident response schema"
            )

        if (
            type(response["action"]) is not str
            or response["action"] not in ("created", "updated")
            or response["simulation_mode"] is not True
            or response["severity"] != "critical"
            or type(response["incident_id"]) is not int
            or response["incident_id"] <= 0
            or type(response["event_count"]) is not int
            or response["event_count"] <= 0
            or type(response["threat_score"]) is not int
            or not correlation["threat_score"]
                <= response["threat_score"] <= 100
        ):
            raise EventAlertBindingError(
                "Incident response is not eligible"
            )

        try:
            if session is None:
                committed = coordinator._verify_committed_incident(
                    correlation,
                    response,
                )
            else:
                prepared = (
                    coordinator._prepare_committed_verification(
                        correlation,
                        response,
                    )
                )

                committed = (
                    coordinator._verify_committed_incident_in_session(
                        session,
                        *prepared,
                    )
                )

        except (
            ResponseSecurityError,
            SQLAlchemyError,
            OSError,
            ValueError,
            TypeError,
            KeyError,
            OverflowError,
        ) as error:
            raise EventAlertBindingError(
                "Committed incident verification failed"
            ) from error

        committed_fields = {
            "incident_id",
            "scope",
            "scope_key",
            "last_seen",
            "event_count",
            "current_score",
            "peak_score",
            "severity",
            "evidence",
            "simulation_mode",
        }

        if (
            type(committed) is not dict
            or set(committed) != committed_fields
        ):
            raise EventAlertBindingError(
                "Invalid committed incident snapshot"
            )

        expected_scope = EventAlertBinding._canonical_json(
            correlation["scope_id"]
        )

        if (
            committed["simulation_mode"] is not True
            or committed["scope"] != "filesystem"
            or committed["scope_key"] != expected_scope
            or committed["last_seen"]
                != snapshot.correlated_at.isoformat()
            or committed["severity"] != "critical"
            or type(committed["incident_id"]) is not int
            or committed["incident_id"] != response["incident_id"]
            or type(committed["event_count"]) is not int
            or committed["event_count"] != response["event_count"]
            or type(committed["peak_score"]) is not int
            or committed["peak_score"] != response["threat_score"]
            or type(committed["current_score"]) is not int
            or committed["current_score"]
                != correlation["threat_score"]
        ):
            raise EventAlertBindingError(
                "Committed incident identity mismatch"
            )

        records = committed["evidence"]

        if type(records) is not list:
            raise EventAlertBindingError(
                "Invalid committed evidence container"
            )

        persisted = deepcopy(correlation)
        persisted["evidence"] = records
        persisted["evidence_count"] = len(records)

        self.validate_correlation(snapshot, persisted)

        incoming_records = sorted(
            correlation["evidence"],
            key=lambda record: record["alert"]["type"],
        )

        committed_records = sorted(
            records,
            key=lambda record: record["alert"]["type"],
        )

        if (
            EventAlertBinding._canonical_json(incoming_records)
            != EventAlertBinding._canonical_json(committed_records)
        ):
            raise EventAlertBindingError(
                "Committed evidence snapshot mismatch"
            )

        if (
            self._validate_configuration() != thresholds
            or self.config.monitoring.window_seconds != 60
            or self.config.storage.database != "data/rdrs.db"
            or coordinator.config is not self.config
            or coordinator.root != self._root
        ):
            raise EventAlertBindingError(
                "Association configuration changed"
            )

        return {
            "binding": snapshot,
            "incident_id": committed["incident_id"],
            "event_count": committed["event_count"],
            "current_score": committed["current_score"],
            "peak_score": committed["peak_score"],
            "source_relative_path":
                snapshot.observation.observed_relative_path,
            "source_signature":
                snapshot.observation.source_signature,
            "correlated_at": snapshot.correlated_at,
            "simulation_mode": True,
        }
