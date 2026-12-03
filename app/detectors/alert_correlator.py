import math
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock

from app.detectors.threat_scorer import ThreatScorer
from app.detectors.aggregate_entropy_validation import (
    validate_aggregate_entropy,
)


class AlertCorrelator:
    """Correlate simulation-only alerts within separate scopes."""

    FILESYSTEM_TYPES = {
        "rapid_modifications",
        "mass_renames",
        "mass_extension_changes",
        "high_entropy",
    }

    def __init__(
        self, config, *, max_process_scopes=10000
    ):
        if (
            type(max_process_scopes) is not int
            or not 1 <= max_process_scopes <= 1000000
        ):
            raise ValueError("Invalid process scope capacity")

        self.max_process_scopes = max_process_scopes
        self.config = config
        self.scorer = ThreatScorer(config)
        self.window_seconds = config.monitoring.window_seconds
        self.sandbox = Path("data/sandbox").resolve()

        self.evidence = {}
        self.last_timestamp = None
        self.lock = RLock()

    def _timestamp(self, timestamp=None):
        """Normalize timestamps to UTC."""

        if timestamp is None:
            timestamp = datetime.now(timezone.utc)

        if (
            not isinstance(timestamp, datetime)
            or timestamp.utcoffset() is None
        ):
            raise ValueError("Timestamp must be timezone-aware")

        return timestamp.astimezone(timezone.utc)

    def _validate_path(self, value):
        """Validate filesystem evidence paths."""

        if not isinstance(value, str) or not value.strip():
            raise ValueError("Invalid evidence path")

        path = Path(value).resolve()

        if not path.is_relative_to(self.sandbox):
            raise ValueError("Evidence outside sandbox")

        return str(path)

    def _scope(self, alert):
        """Determine the correlation scope."""

        if not isinstance(alert, dict):
            raise TypeError("Alert must be a dictionary")

        if alert.get("simulation_mode") is not True:
            raise ValueError("Simulation mode required")

        alert_type = alert.get("type")

        if not isinstance(alert_type, str):
            raise ValueError("Invalid alert type")

        if alert_type == "average_high_entropy":
            validate_aggregate_entropy(alert, self.config)
            return ("filesystem", str(self.sandbox))

        if alert_type in self.FILESYSTEM_TYPES:
            self._validate_path(alert.get("file_path"))

            destination = alert.get("destination_path")

            if destination is not None:
                self._validate_path(destination)

            if (
                alert_type == "high_entropy"
                and alert.get("detected") is not True
            ):
                raise ValueError("Entropy detection not confirmed")

            return ("filesystem", str(self.sandbox))

        if alert_type == "cpu_spike":
            if alert.get("detected") is not True:
                raise ValueError("CPU detection not confirmed")

            pid = alert.get("pid")
            created = alert.get("create_time")

            if (
                type(pid) is not int
                or pid <= 0
                or type(created) not in (int, float)
                or not math.isfinite(created)
                or created <= 0
            ):
                raise ValueError("Invalid process identity")

            return ("process", pid, created)

        raise ValueError(f"Unsupported alert type: {alert_type}")

    def _advance(self, now):
        """Expire old evidence and reject out-of-order input."""

        if (
            self.last_timestamp is not None
            and now < self.last_timestamp
        ):
            raise ValueError("Out-of-order timestamp")

        self.last_timestamp = now
        cutoff = now - timedelta(seconds=self.window_seconds)

        for scope in list(self.evidence):
            records = self.evidence[scope]

            self.evidence[scope] = {
                kind: record
                for kind, record in records.items()
                if cutoff < record["timestamp"] <= now
            }

            if not self.evidence[scope]:
                del self.evidence[scope]

    def _ensure_scope_capacity(self, scope):
        """Bound process scopes without evicting filesystem evidence."""

        if scope[0] != "process" or scope in self.evidence:
            return

        process_scopes = [
            key for key in self.evidence
            if key[0] == "process"
        ]

        if len(process_scopes) >= self.max_process_scopes:
            del self.evidence[process_scopes[0]]

    def _result(self, scope):
        """Calculate the current score for one scope."""

        records = self.evidence[scope]
        result = self.scorer.calculate(records.keys())

        result.update({
            "scope": scope[0],
            "scope_id": list(scope[1:]),
            "window_seconds": self.window_seconds,
            "evidence_count": len(records),
            "evidence": [
                {
                    "timestamp": record["timestamp"].isoformat(),
                    "alert": deepcopy(record["alert"]),
                }
                for _, record in sorted(records.items())
            ],
            "process_attributed": False,
        })

        return result

    def ingest(self, alert, timestamp=None):
        """Validate, correlate and score one detector alert."""

        with self.lock:
            scope = self._scope(alert)
            now = self._timestamp(timestamp)
            snapshot = deepcopy(alert)

            self._advance(now)
            self._ensure_scope_capacity(scope)

            records = self.evidence.setdefault(scope, {})

            records[alert["type"]] = {
                "timestamp": now,
                "alert": snapshot,
            }

            return self._result(scope)

    def ingest_transactionally(
        self, alert, persist, timestamp=None
    ):
        """Restore correlation state if persistence is unconfirmed.

        The callback must explicitly return True after confirmed
        persistence. It must not re-enter or mutate this correlator.
        Database commit uncertainty must be reconciled by the caller.
        """
        if not callable(persist):
            raise ValueError("Invalid persistence callback")

        with self.lock:
            previous_evidence = deepcopy(self.evidence)
            previous_timestamp = self.last_timestamp

            try:
                result = self.ingest(alert, timestamp)

                if persist(deepcopy(result)) is not True:
                    raise RuntimeError(
                        "Correlation persistence not confirmed"
                    )

                return result

            except BaseException:
                self.evidence = previous_evidence
                self.last_timestamp = previous_timestamp
                raise

    def ingest_observation_transactionally(
        self, alert, persist, observed_at, processed_at
    ):
        """Correlate fresh aggregate evidence without refreshing its age."""

        if not callable(persist):
            raise ValueError("Invalid persistence callback")

        with self.lock:
            scope = self._scope(alert)

            if alert["type"] != "average_high_entropy":
                raise ValueError("Aggregate entropy evidence required")

            if observed_at is None or processed_at is None:
                raise ValueError("Explicit timestamps required")

            observed = self._timestamp(observed_at)
            processed = self._timestamp(processed_at)

            age = (processed - observed).total_seconds()

            if age < 0:
                raise ValueError("Observation timestamp is in the future")

            if age >= self.window_seconds:
                raise ValueError("Observation has expired")

            previous_evidence = deepcopy(self.evidence)
            previous_timestamp = self.last_timestamp

            try:
                self._advance(processed)

                records = self.evidence.setdefault(scope, {})
                existing = records.get(alert["type"])

                if (
                    existing is not None
                    and observed < existing["timestamp"]
                ):
                    raise ValueError("Older aggregate observation")

                records[alert["type"]] = {
                    "timestamp": observed,
                    "alert": deepcopy(alert),
                }

                result = self._result(scope)

                if persist(deepcopy(result)) is not True:
                    raise RuntimeError(
                        "Correlation persistence not confirmed"
                    )

                return result

            except BaseException:
                self.evidence = previous_evidence
                self.last_timestamp = previous_timestamp
                raise

    def snapshot(self, timestamp=None):
        """Return current scores after expiring stale evidence."""

        with self.lock:
            now = self._timestamp(timestamp)
            self._advance(now)

            return [
                self._result(scope)
                for scope in self.evidence
            ]
