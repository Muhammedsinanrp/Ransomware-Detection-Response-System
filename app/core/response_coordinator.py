"""Simulation-only response coordination foundation."""


from pathlib import Path

from app.core.response_manager import (
    ResponseManager,
    ResponseSecurityError,
)
from app.core.incident_manager import IncidentManager
from app.core.evidence_metadata_store import EvidenceMetadataStore
from app.core.evidence_audit import EvidenceAuditLogger


class ResponseCoordinator:
    """Coordinate defensive evidence collection after incident persistence."""

    def __init__(self, config, incident_manager):
        self.config = config
        self._validate_configuration()

        if not isinstance(incident_manager, IncidentManager):
            raise ResponseSecurityError(
                "Valid Incident Manager required"
            )

        self.incident_manager = incident_manager
        self.root = Path.cwd().resolve()

        from app.core.database_identity import (
            DatabaseIdentityGuard,
            DatabaseIdentityError,
        )

        try:
            self._database_identity_guard = DatabaseIdentityGuard(
                config, self.root, incident_manager
            )
        except DatabaseIdentityError as error:
            raise ResponseSecurityError(
                "Database identity initialization failed"
            ) from error

        self.response_manager = ResponseManager(config)
        self.metadata_store = EvidenceMetadataStore(config)
        self.audit_logger = EvidenceAuditLogger(config)

    def _validate_configuration(self):
        """Require the restricted simulation configuration."""

        if self.config.app.simulation_mode is not True:
            raise ResponseSecurityError(
                "Simulation mode required"
            )

        if self.config.monitoring.directories != ["data/sandbox"]:
            raise ResponseSecurityError(
                "Restricted sandbox monitoring required"
            )

        if self.config.storage.quarantine != "data/quarantine":
            raise ResponseSecurityError(
                "Restricted quarantine path required"
            )

        threshold = self.config.severity.critical_min

        if type(threshold) is not int or not 0 <= threshold <= 100:
            raise ResponseSecurityError(
                "Invalid critical severity threshold"
            )


    def _evaluate_eligibility(
        self, correlation_result, incident_response,
        *, allow_committed_merge=False,
    ):
        # Preliminary eligibility only. No response authorization.
        self._validate_configuration()

        if not isinstance(correlation_result, dict):
            raise ResponseSecurityError("Invalid correlation result")

        if not isinstance(incident_response, dict):
            raise ResponseSecurityError("Invalid incident response")

        if correlation_result.get("simulation_mode") is not True:
            raise ResponseSecurityError("Invalid correlation simulation flag")

        if incident_response.get("simulation_mode") is not True:
            raise ResponseSecurityError("Invalid incident simulation flag")

        scope = correlation_result.get("scope")

        if scope not in ("filesystem", "process"):
            raise ResponseSecurityError("Invalid correlation scope")

        score = correlation_result.get("threat_score")

        if type(score) is not int or not 0 <= score <= 100:
            raise ResponseSecurityError("Invalid current threat score")

        warning = self.config.severity.warning_min
        critical = self.config.severity.critical_min

        if type(warning) is not int or not 0 <= warning < critical:
            raise ResponseSecurityError("Invalid severity thresholds")

        severity = (
            "critical" if score >= critical
            else "warning" if score >= warning
            else "low"
        )

        if correlation_result.get("severity") != severity:
            raise ResponseSecurityError("Current severity mismatch")

        if scope == "process":
            return False

        if severity != "critical":
            if allow_committed_merge is not True:
                return False

            if incident_response.get("action") != "updated":
                return False

            if incident_response.get("severity") != "critical":
                return False

        action = incident_response.get("action")

        if action not in ("created", "updated"):
            return False

        incident_id = incident_response.get("incident_id")

        if type(incident_id) is not int or incident_id <= 0:
            raise ResponseSecurityError("Invalid incident identifier")

        peak_score = incident_response.get("threat_score")

        if type(peak_score) is not int or not score <= peak_score <= 100:
            raise ResponseSecurityError("Invalid incident peak score")

        if incident_response.get("severity") != "critical":
            raise ResponseSecurityError("Incident severity mismatch")

        event_count = incident_response.get("event_count")

        if type(event_count) is not int or event_count <= 0:
            raise ResponseSecurityError("Invalid incident event count")

        return True


    def _verify_committed_incident(
        self, correlation_result, incident_response
    ):
        """Read-only verification. Does not authorize copying."""

        from sqlalchemy import text

        manager, scorer, incoming, response = (
            self._prepare_committed_verification(
                correlation_result, incident_response
            )
        )

        with manager.session_factory() as session:
            session.execute(text("BEGIN"))

            return self._verify_committed_incident_in_session(
                session, manager, scorer, incoming, response
            )


    def _prepare_committed_verification(
        self, correlation_result, incident_response
    ):
        """Validate inputs before committed incident verification."""
        from copy import deepcopy
        from app.detectors.threat_scorer import ThreatScorer

        correlation_result = deepcopy(correlation_result)
        incident_response = deepcopy(incident_response)

        if not self._evaluate_eligibility(
            correlation_result, incident_response,
            allow_committed_merge=True,
        ):
            raise ResponseSecurityError("Incident is not eligible")

        manager = self.incident_manager

        # Reject configuration drift between the two components.
        scorer = ThreatScorer(self.config)

        if (
            manager.scorer.weights != scorer.weights
            or manager.scorer.warning_min != scorer.warning_min
            or manager.scorer.critical_min != scorer.critical_min
            or manager.window_seconds
            != self.config.monitoring.window_seconds
            or manager.thresholds
            != self.config.thresholds.model_dump()
        ):
            raise ResponseSecurityError("Incident configuration mismatch")

        try:
            incoming = manager._validate(correlation_result)
        except (ValueError, TypeError, KeyError, OverflowError) as error:
            raise ResponseSecurityError(
                "Invalid incoming evidence"
            ) from error

        from app.core.database_identity import DatabaseIdentityError

        try:
            self._database_identity_guard.validate(manager)
        except DatabaseIdentityError as error:
            raise ResponseSecurityError(
                "Database identity verification failed"
            ) from error

        return manager, scorer, incoming, incident_response


    def _verify_committed_incident_in_session(
        self, session, manager, scorer, incoming,
        incident_response,
    ):
        """Verify committed evidence using a caller-owned transaction.

        This method does not begin, commit or close the transaction.
        Its result does not authorize response execution.
        """

        import json
        from copy import deepcopy
        from sqlalchemy import select
        from app.database.models import Incident
        from app.core.database_identity import DatabaseIdentityError

        try:
            self._database_identity_guard.validate_session(
                manager, session
            )
        except DatabaseIdentityError as error:
            raise ResponseSecurityError(
                "Database session identity verification failed"
            ) from error

        if (
            not session.is_active
            or not session.in_transaction()
            or session.in_nested_transaction()
        ):
            raise ResponseSecurityError(
                "Active non-nested transaction required"
            )

        connection = session.connection()
        raw_connection = (
            connection.connection.driver_connection
        )

        if raw_connection.in_transaction is not True:
            raise ResponseSecurityError(
                "Active SQLite transaction required"
            )

        if (
            session.new
            or session.dirty
            or session.deleted
            or session.identity_map
        ):
            raise ResponseSecurityError(
                "Clean verification session required"
            )

        statement = (
            select(Incident)
            .where(
                Incident.scope == incoming["scope"],
                Incident.scope_key == incoming["scope_key"],
                Incident.simulation_mode.is_(True),
            )
            .order_by(
                Incident.last_seen.desc(),
                Incident.id.desc(),
            )
            .limit(1)
        )

        incident = session.scalars(
            statement.execution_options(
                populate_existing=True,
                autoflush=False,
            )
        ).first()

        if incident is None:
            raise ResponseSecurityError("Committed incident not found")

        if incident.id != incident_response["incident_id"]:
            raise ResponseSecurityError("Committed incident ID mismatch")

        if incident.status != "open":
            raise ResponseSecurityError("Committed incident is not open")

        if incident.simulation_mode is not True:
            raise ResponseSecurityError("Invalid committed simulation flag")

        if incident.scope != "filesystem":
            raise ResponseSecurityError("Invalid committed scope")

        if incident.scope_key != incoming["scope_key"]:
            raise ResponseSecurityError("Committed scope mismatch")

        if (
            incident.last_seen is None
            or manager._utc(incident.last_seen)
            != incoming["timestamp"]
        ):
            raise ResponseSecurityError("Committed timestamp mismatch")

        if incident.event_count != incident_response["event_count"]:
            raise ResponseSecurityError("Committed event count mismatch")

        if incident.threat_score != incident_response["threat_score"]:
            raise ResponseSecurityError("Committed peak score mismatch")

        if incident.severity != incident_response["severity"]:
            raise ResponseSecurityError("Committed severity mismatch")

        if (
            incident_response["action"] == "created"
            and incident.event_count != 1
        ):
            raise ResponseSecurityError("Invalid created incident count")

        if (
            incident_response["action"] == "updated"
            and incident.event_count < 2
        ):
            raise ResponseSecurityError("Invalid updated incident count")

        try:
            records = json.loads(incident.evidence_json)

            if not isinstance(records, list) or not records:
                raise ValueError("Missing persisted evidence")

            indicators = [
                record["alert"]["type"]
                for record in records
            ]

            calculated = scorer.calculate(indicators)

            persisted_result = {
                **calculated,
                "scope": incident.scope,
                "scope_id": json.loads(incident.scope_key),
                "window_seconds": manager.window_seconds,
                "evidence_count": len(records),
                "evidence": records,
                "process_attributed": False,
            }

            validated = manager._validate(persisted_result)

        except (
            ValueError, TypeError, KeyError,
            IndexError, OverflowError,
        ) as error:
            raise ResponseSecurityError(
                "Invalid committed evidence"
            ) from error

        if validated["scope_key"] != incoming["scope_key"]:
            raise ResponseSecurityError("Persisted evidence scope mismatch")

        if validated["timestamp"] != incoming["timestamp"]:
            raise ResponseSecurityError("Persisted evidence timestamp mismatch")

        if validated["evidence_json"] != incident.evidence_json:
            raise ResponseSecurityError("Noncanonical committed evidence")

        persisted_by_type = {
            record["alert"]["type"]: record
            for record in records
        }

        for record in json.loads(incoming["evidence_json"]):
            kind = record["alert"]["type"]

            if manager._json(
                persisted_by_type.get(kind)
            ) != manager._json(record):
                raise ResponseSecurityError(
                    "Incoming evidence not committed"
                )

        if validated["severity"] != "critical":
            raise ResponseSecurityError(
                "Committed current severity is not critical"
            )

        if validated["score"] > incident.threat_score:
            raise ResponseSecurityError(
                "Committed current score exceeds peak"
            )

        if scorer.classify(incident.threat_score) != incident.severity:
            raise ResponseSecurityError(
                "Committed peak classification mismatch"
            )

        self._validate_configuration()

        try:
            self._database_identity_guard.validate_session(
                manager, session
            )
        except DatabaseIdentityError as error:
            raise ResponseSecurityError(
                "Final database identity verification failed"
            ) from error

        return {
            "incident_id": incident.id,
            "scope": incident.scope,
            "scope_key": incident.scope_key,
            "last_seen": validated["timestamp"].isoformat(),
            "event_count": incident.event_count,
            "current_score": validated["score"],
            "peak_score": incident.threat_score,
            "severity": validated["severity"],
            "evidence": deepcopy(records),
            "simulation_mode": True,
        }


    def _select_evidence_candidates(
        self, correlation_result, incident_response
    ):
        """Select validated candidates without collecting evidence."""

        from copy import deepcopy
        import errno

        self._validate_configuration()

        snapshot = self._verify_committed_incident(
            correlation_result, incident_response
        )

        candidates = {}
        skipped = []
        rejected = []
        identities = {}

        for record in snapshot["evidence"]:
            alert = record["alert"]
            kind = alert["type"]

            if kind == "average_high_entropy":
                skipped.append({
                    "type": kind,
                    "reason": "Aggregate evidence has no file provenance",
                })
                continue

            if kind == "high_entropy":
                skipped.append({
                    "type": kind,
                    "reason": "Original path provenance unavailable",
                })
                continue

            if kind not in (
                "rapid_modifications",
                "mass_renames",
                "mass_extension_changes",
            ):
                raise ResponseSecurityError(
                    "Unsupported candidate evidence type"
                )

            source_path = alert.get("file_path")
            destination = alert.get("destination_path")

            if kind in (
                "mass_renames",
                "mass_extension_changes",
            ) and destination is None:
                skipped.append({
                    "type": kind,
                    "reason": "Rename destination unavailable",
                })
                continue

            path = (
                destination
                if destination is not None
                else source_path
            )

            try:
                if type(path) is not str or not path.strip():
                    raise ResponseSecurityError(
                        "Invalid candidate path"
                    )

                if any(
                    ord(character) < 32
                    or ord(character) == 127
                    for character in path
                ):
                    raise ResponseSecurityError(
                        "Candidate path contains control characters"
                    )

                # Check both lexical boundaries for moved events.
                self.response_manager._relative_source(source_path)

                if destination is not None:
                    self.response_manager._relative_source(destination)

                # Never resolve the candidate before secure opening.
                info = self.response_manager.validate_source(
                    path,
                    include_signature=True,
                )

                signature = info.get("source_signature")

                if (
                    type(signature) is not tuple
                    or len(signature) != 7
                    or any(
                        type(value) is not int
                        for value in signature
                    )
                ):
                    raise ResponseSecurityError(
                        "Invalid candidate source signature"
                    )

                if (
                    signature[0] != info["device"]
                    or signature[1] != info["inode"]
                    or signature[4] != info["size_bytes"]
                    or signature[0] < 0
                    or signature[1] <= 0
                    or signature[3] != 1
                    or signature[2] < 0
                ):
                    raise ResponseSecurityError(
                        "Inconsistent candidate source signature"
                    )

                import stat

                if not stat.S_ISREG(signature[2]):
                    raise ResponseSecurityError(
                        "Invalid candidate source file mode"
                    )

                size = info["size_bytes"]

                if (
                    type(size) is not int
                    or size < 0
                    or size > self.response_manager.MAX_FILE_BYTES
                ):
                    raise ResponseSecurityError(
                        "Candidate exceeds file size limit"
                    )

                relative = info["relative_path"]

                identity = (
                    info["device"],
                    info["inode"],
                )

                if relative in candidates:
                    previous = candidates[relative]

                    if (
                        previous["device"],
                        previous["inode"],
                        previous["size_bytes"],
                    ) != (
                        info["device"],
                        info["inode"],
                        size,
                    ):
                        raise ResponseSecurityError(
                            "Candidate identity changed"
                        )

                    if previous["source_signature"] != signature:
                        raise ResponseSecurityError(
                            "Candidate source signature changed"
                        )

                    previous["evidence_types"].append(kind)
                    continue

                if identity in identities:
                    raise ResponseSecurityError(
                        "Candidate identity has multiple paths"
                    )

                identities[identity] = relative

                candidates[relative] = {
                    "source_relative_path": (
                        "data/sandbox/" + relative
                    ),
                    "size_bytes": size,
                    "device": info["device"],
                    "inode": info["inode"],
                    "source_signature": signature,
                    "evidence_types": [kind],
                    "simulation_mode": True,
                }

            except ResponseSecurityError as error:
                rejected.append({
                    "type": kind,
                    "reason": str(error),
                })

            except OSError as error:
                if error.errno == errno.ENOENT:
                    skipped.append({
                        "type": kind,
                        "reason": "Candidate source unavailable",
                    })
                else:
                    rejected.append({
                        "type": kind,
                        "reason": "Candidate source access rejected",
                        "errno": error.errno,
                    })

        # Fail closed if any candidate is unsafe.
        if rejected:
            candidates.clear()

        self._validate_configuration()

        return {
            "incident_id": snapshot["incident_id"],
            "event_count": snapshot["event_count"],
            "current_score": snapshot["current_score"],
            "candidates": [
                deepcopy(candidates[key])
                for key in sorted(candidates)
            ],
            "skipped": skipped,
            "rejected": rejected,
            "simulation_mode": True,
        }


    def plan(self, correlation_result, incident_response):
        """Prepare a read-only simulation response plan.

        Planning does not grant execution permission, reserve
        execution, transition authorization, or copy evidence.
        """
        from copy import deepcopy

        self._validate_configuration()

        selection = self._select_evidence_candidates(
            correlation_result,
            incident_response,
        )

        candidates = selection["candidates"]
        rejected = selection["rejected"]

        if rejected:
            status = "blocked"
            candidates = []
        elif not candidates:
            status = "no_candidates"
        else:
            status = "review_required"

        self._validate_configuration()

        return {
            "incident_id": selection["incident_id"],
            "event_count": selection["event_count"],
            "current_score": selection["current_score"],
            "status": status,
            "candidate_count": len(candidates),
            "candidates": deepcopy(candidates),
            "skipped": deepcopy(selection["skipped"]),
            "rejected": deepcopy(rejected),
            "simulation_mode": True,
            "execution_enabled": False,
            "automatic_response": False,
            "authorization_granted": False,
        }

    def process(self, correlation_result, incident_response):
        """Keep response execution disabled until integration is verified."""

        self._validate_configuration()

        raise ResponseSecurityError(
            "Response integration is not enabled"
        )
