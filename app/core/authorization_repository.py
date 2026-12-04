"""Simulation-only persistent authorization repository.

This foundation does not authenticate events, grant execution
permission, or perform evidence collection.
"""

from pathlib import Path
from copy import deepcopy
from hashlib import sha256
from uuid import uuid4
from app.core.response_authorization import (
    ResponseAuthorization,
    ResponseAuthorizationError,
)
from app.core.authorization_fingerprint import fingerprint_committed_alert
from app.core.event_alert_binding import EventAlertBinding
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from app.core.authorization_serialization import (
    serialize_authorization,
    deserialize_authorization,
)
from app.core.authorization_transition_recovery import (
    AuthorizationTransitionSnapshot,
    AuthorizationTransitionRecoveryError,
)
from sqlalchemy.schema import CreateTable
from app.database.models import ResponseAuthorizationRecord
from datetime import datetime, timedelta, timezone

from app.core.database_identity import (
    DatabaseIdentityGuard,
    DatabaseIdentityError,
)
from app.core.incident_manager import IncidentManager
from app.core.response_coordinator import ResponseCoordinator
from app.core.event_alert_binding import EventAlertBindingValidator


class AuthorizationRepositoryError(RuntimeError):
    """Reject invalid authorization repository operations."""


class AuthorizationCommitUncertainError(
    AuthorizationRepositoryError
):
    """A commit attempt failed with an uncertain persistent outcome.

    The attempted authorization is reconciliation data only.
    It does not establish persistence or execution permission.
    """

    def __init__(self, authorization):
        if type(authorization) is not ResponseAuthorization:
            raise AuthorizationRepositoryError(
                "Invalid uncertain authorization record"
            )

        values = serialize_authorization(authorization)

        if (
            authorization.status != "claimed"
            or authorization.simulation_mode is not True
        ):
            raise AuthorizationRepositoryError(
                "Invalid uncertain claim state"
            )

        self._attempted_values = tuple(
            sorted(values.items())
        )

        super().__init__(
            "Authorization commit outcome uncertain"
        )

    @property
    def authorization_id(self):
        """Return the attempted authorization identifier."""
        return dict(self._attempted_values)[
            "authorization_id"
        ]

    @property
    def attempted_values(self):
        """Return a detached copy of canonical claim values."""
        return dict(self._attempted_values)


class AuthorizationTransitionCommitUncertainError(
    AuthorizationRepositoryError
):
    """A lifecycle transition commit has an uncertain outcome.

    Recovery snapshots are diagnostic only. They do not
    establish persistence, execution ownership, event
    authenticity, or permission to execute a response.
    """

    def __init__(self, original, successor):
        try:
            snapshot = AuthorizationTransitionSnapshot(
                original,
                successor,
            )

        except AuthorizationTransitionRecoveryError as error:
            raise AuthorizationRepositoryError(
                "Invalid uncertain transition snapshot"
            ) from error

        self._transition_snapshot = snapshot

        super().__init__(
            "Authorization transition commit outcome uncertain"
        )

        self.add_note(
            "Transition commit outcome is uncertain; "
            "automatic retry is prohibited."
        )

    @property
    def authorization_id(self):
        """Return the affected authorization identifier."""
        return self._transition_snapshot.authorization_id

    @property
    def original_values(self):
        """Return detached original authorization values."""
        return self._transition_snapshot.original_values

    @property
    def successor_values(self):
        """Return detached intended successor values."""
        return self._transition_snapshot.successor_values

    @property
    def original(self):
        """Reconstruct the original authorization."""
        return self._transition_snapshot.original

    @property
    def successor(self):
        """Reconstruct the intended successor."""
        return self._transition_snapshot.successor


class AuthorizationRollbackError(
    AuthorizationRepositoryError
):
    """Rollback failed and transaction cleanup is uncertain."""

    def __init__(self, operation_error, rollback_error):
        if (
            not isinstance(operation_error, BaseException)
            or not isinstance(rollback_error, BaseException)
        ):
            raise AuthorizationRepositoryError(
                "Invalid rollback failure context"
            )

        self.operation_error = operation_error
        self.rollback_error = rollback_error

        super().__init__(
            "Authorization rollback failed"
        )


class AuthorizationSessionCleanupError(
    AuthorizationRepositoryError
):
    """Session cleanup failed; transaction reuse is prohibited.

    Recovery context is diagnostic only. It does not grant
    execution permission or authorize an automatic retry.
    """

    def __init__(
        self,
        cleanup_error,
        *,
        operation_error=None,
        invalidation_error=None,
        authorization_uncertainty=None,
        commit_completed=False,
    ):
        if not isinstance(cleanup_error, BaseException):
            raise AuthorizationRepositoryError(
                "Invalid session cleanup failure context"
            )

        if (
            operation_error is not None
            and not isinstance(operation_error, BaseException)
        ):
            raise AuthorizationRepositoryError(
                "Invalid session operation failure context"
            )

        if (
            invalidation_error is not None
            and not isinstance(invalidation_error, BaseException)
        ):
            raise AuthorizationRepositoryError(
                "Invalid session invalidation failure context"
            )

        if type(commit_completed) is not bool:
            raise AuthorizationRepositoryError(
                "Invalid session commit completion state"
            )

        if (
            authorization_uncertainty is not None
            and type(authorization_uncertainty)
            not in (
                AuthorizationCommitUncertainError,
                AuthorizationTransitionCommitUncertainError,
            )
        ):
            raise AuthorizationRepositoryError(
                "Invalid session authorization recovery context"
            )

        # A completed commit can still be followed by an
        # interruption before the operation returns.
        # Preserve that diagnostic context without granting
        # execution permission or allowing automatic retry.
        if commit_completed and (
            authorization_uncertainty is None
            or (
                operation_error is not None
                and not isinstance(
                    operation_error,
                    (KeyboardInterrupt, SystemExit),
                )
            )
        ):
            raise AuthorizationRepositoryError(
                "Invalid completed commit recovery context"
            )

        self.cleanup_error = cleanup_error
        self.operation_error = operation_error
        self.invalidation_error = invalidation_error

        self.authorization_uncertainty = (
            authorization_uncertainty
        )

        self.commit_completed = commit_completed

        super().__init__(
            "Authorization session cleanup failed"
        )

        self.add_note(
            "Session cleanup failed; "
            "automatic retry is prohibited."
        )


class AuthorizationRepository:
    """Own restricted database dependencies for authorization claims."""

    MAX_CLAIM_DELAY = timedelta(seconds=5)

    def __init__(
        self, config, coordinator, *,
        require_clear=False,
    ):
        if type(require_clear) is not bool:
            raise AuthorizationRepositoryError(
                "Invalid authorization safety policy"
            )

        self._require_clear = require_clear

        if type(coordinator) is not ResponseCoordinator:
            raise AuthorizationRepositoryError(
                "Valid response coordinator required"
            )

        if coordinator.config is not config:
            raise AuthorizationRepositoryError(
                "Coordinator configuration mismatch"
            )

        self._config = config
        self._coordinator = coordinator
        self._root = Path.cwd().resolve()
        self._manager = coordinator.incident_manager

        if type(self._manager) is not IncidentManager:
            raise AuthorizationRepositoryError(
                "Valid incident manager required"
            )

        if coordinator.root != self._root:
            raise AuthorizationRepositoryError(
                "Coordinator root mismatch"
            )

        try:
            self._guard = DatabaseIdentityGuard(
                config,
                self._root,
                self._manager,
            )

            self._coordinator_guard = (
                coordinator._database_identity_guard
            )

            if type(self._coordinator_guard) is not DatabaseIdentityGuard:
                raise AuthorizationRepositoryError(
                    "Invalid coordinator database guard"
                )

            self._factory = self._manager.session_factory
            self._validator = EventAlertBindingValidator(config)

            self._validate_dependencies()

        except DatabaseIdentityError as error:
            raise AuthorizationRepositoryError(
                "Repository database identity rejected"
            ) from error

    def _validate_dependencies(self):
        """Reject configuration and dependency substitution."""

        if (
            self._config.app.simulation_mode is not True
            or self._config.monitoring.directories != ["data/sandbox"]
            or self._config.storage.database != "data/rdrs.db"
            or self._config.storage.quarantine != "data/quarantine"
            or Path.cwd().resolve() != self._root
            or self._coordinator.config is not self._config
            or self._coordinator.root != self._root
            or self._coordinator.incident_manager is not self._manager
            or self._manager.session_factory is not self._factory
            or self._coordinator._database_identity_guard
                is not self._coordinator_guard
            or type(self._validator) is not EventAlertBindingValidator
            or self._validator.config is not self._config
            or self._validator._root != self._root
        ):
            raise AuthorizationRepositoryError(
                "Repository dependency identity changed"
            )

        try:
            self._guard.validate(self._manager)
            self._coordinator_guard.validate(self._manager)

        except DatabaseIdentityError as error:
            raise AuthorizationRepositoryError(
                "Repository database identity rejected"
            ) from error


    @classmethod
    def _validate_claim_freshness(cls, correlated_at, claimed_at):
        """Reject expired or future-dated simulation claims."""

        for value in (correlated_at, claimed_at):
            if (
                type(value) is not datetime
                or value.tzinfo is not timezone.utc
            ):
                raise AuthorizationRepositoryError(
                    "Claim timestamp must use UTC"
                )

        delay = claimed_at - correlated_at

        if delay < timedelta(0):
            raise AuthorizationRepositoryError(
                "Claim precedes correlation"
            )

        if delay > cls.MAX_CLAIM_DELAY:
            raise AuthorizationRepositoryError(
                "Authorization claim expired"
            )

    def _fresh_claim_timestamp(self, correlated_at):
        """Generate and validate an internal UTC claim timestamp."""

        claimed_at = datetime.now(timezone.utc)

        self._validate_claim_freshness(
            correlated_at,
            claimed_at,
        )

        return claimed_at


    def _validate_storage_schema(self, session):
        """Verify authorization storage inside the trusted transaction."""

        self._validate_dependencies()
        self._guard.validate_session(self._manager, session)

        connection = session.connection()

        if (
            not session.is_active
            or not session.in_transaction()
            or session.in_nested_transaction()
            or connection.connection.driver_connection.in_transaction
                is not True
        ):
            raise AuthorizationRepositoryError(
                "Active storage transaction required"
            )

        if connection.execute(
            text("PRAGMA ignore_check_constraints")
        ).scalar_one() != 0:
            raise AuthorizationRepositoryError(
                "Check constraint enforcement required"
            )

        table = ResponseAuthorizationRecord.__table__

        expected = str(
            CreateTable(table).compile(
                dialect=connection.dialect
            )
        ).strip()

        actual = connection.execute(
            text(
                "SELECT sql FROM main.sqlite_schema "
                "WHERE type = 'table' "
                "AND name = :name"
            ),
            {"name": table.name},
        ).scalar_one_or_none()

        if type(actual) is not str:
            raise AuthorizationRepositoryError(
                "Authorization storage table missing"
            )

        if actual.strip() != expected:
            raise AuthorizationRepositoryError(
                "Authorization storage schema mismatch"
            )

        triggers = connection.execute(
            text(
                "SELECT count(*) FROM main.sqlite_schema "
                "WHERE type = 'trigger' "
                "AND tbl_name = :name"
            ),
            {"name": table.name},
        ).scalar_one()

        if triggers != 0:
            raise AuthorizationRepositoryError(
                "Unexpected authorization storage trigger"
            )

        indexes = connection.execute(
            text(
                "PRAGMA main.index_list"
                "('response_authorizations')"
            )
        ).mappings().all()

        unique_columns = set()

        for index in indexes:
            if index["unique"] != 1:
                continue

            if index["partial"] != 0:
                raise AuthorizationRepositoryError(
                    "Partial authorization unique index"
                )

            columns = connection.execute(
                text(
                    "SELECT name FROM pragma_index_info("
                    ":name, 'main') ORDER BY seqno"
                ),
                {"name": index["name"]},
            ).scalars().all()

            unique_columns.add(tuple(columns))

        if unique_columns != {
            ("authorization_id",),
            ("event_id",),
            ("binding_id",),
            ("event_fingerprint",),
        }:
            raise AuthorizationRepositoryError(
                "Authorization unique indexes mismatch"
            )

        self._guard.validate_session(
            self._manager,
            session,
        )


    def _build_authorization(
        self,
        session,
        binding,
        correlation_result,
        incident_response,
    ):
        """Construct a simulation claim without persisting or executing it."""

        self._validate_storage_schema(session)

        correlation = deepcopy(correlation_result)
        response = deepcopy(incident_response)

        association = (
            self._validator._validate_committed_incident_in_session(
                binding,
                correlation,
                response,
                coordinator=self._coordinator,
                session=session,
            )
        )

        snapshot = association["binding"]
        observation = snapshot.observation

        records = [
            record
            for record in correlation["evidence"]
            if (
                record["alert"]["type"] == snapshot.alert_type
                and record["timestamp"]
                    == snapshot.correlated_at.isoformat()
                and EventAlertBinding._canonical_json(
                    record["alert"]
                ) == snapshot.alert_json
            )
        ]

        if len(records) != 1:
            raise AuthorizationRepositoryError(
                "Unique current evidence record required"
            )

        scope_key = EventAlertBinding._canonical_json(
            correlation["scope_id"]
        )

        fingerprint = fingerprint_committed_alert(
            project_root=str(self._root),
            incident_id=association["incident_id"],
            scope=correlation["scope"],
            scope_key=scope_key,
            evidence_record=records[0],
            simulation_mode=True,
        )

        correlation["evidence"] = sorted(
            correlation["evidence"],
            key=lambda record: record["alert"]["type"],
        )

        correlation_digest = sha256(
            EventAlertBinding._canonical_json(
                correlation
            ).encode("ascii")
        ).hexdigest()

        claimed_at = self._fresh_claim_timestamp(
            snapshot.correlated_at
        )

        authorization = ResponseAuthorization(
            authorization_id=uuid4(),
            event_id=observation.event_id,
            binding_id=snapshot.binding_id,
            incident_id=association["incident_id"],
            incident_event_count=association["event_count"],
            event_fingerprint=fingerprint,
            correlation_sha256=correlation_digest,
            source_relative_path=association[
                "source_relative_path"
            ],
            source_signature=association["source_signature"],
            observed_at=observation.observed_at,
            correlated_at=snapshot.correlated_at,
            claimed_at=claimed_at,
            status="claimed",
            simulation_mode=True,
        )

        self._validate_dependencies()

        self._guard.validate_session(
            self._manager,
            session,
        )

        return authorization



    def _require_clear_authorizations(self, session):
        """Reject unresolved or invalid authorization states."""

        self._validate_dependencies()
        self._guard.validate_session(self._manager, session)
        self._validate_storage_schema(session)

        rows = session.execute(
            text(
                "SELECT status, simulation_mode, COUNT(*) "
                "FROM main.response_authorizations "
                "GROUP BY status, simulation_mode"
            )
        ).all()

        allowed = {
            "claimed",
            "executing",
            "recovery_required",
            "completed",
            "failed",
        }

        for status, simulation_mode, count in rows:
            if (
                type(status) is not str
                or status not in allowed
                or type(simulation_mode) is not int
                or simulation_mode != 1
                or type(count) is not int
                or count < 1
            ):
                raise AuthorizationRepositoryError(
                    "Invalid persisted authorization state"
                )

            if status not in {"completed", "failed"}:
                raise AuthorizationRepositoryError(
                    "Unresolved authorization requires review"
                )


    def require_safe_startup(self):
        """Assess startup safety using a trusted database session."""

        self._validate_dependencies()

        with self._factory() as session:
            try:
                session.execute(text("BEGIN"))

                self._require_clear_authorizations(session)

                self._validate_dependencies()
                self._guard.validate_session(
                    self._manager,
                    session,
                )

            finally:
                session.rollback()

        self._validate_dependencies()

        return True

    def _claim_authorization(
        self,
        binding,
        correlation_result,
        incident_response,
    ):
        """Persist one simulation claim in an owned SQLite transaction.

        A stored claim does not authenticate the originating event
        or grant permission to execute a response.
        """

        self._validate_dependencies()

        session = self._factory()
        commit_attempted = False
        commit_completed = False
        uncertainty = None
        operation_error = None

        try:
            try:
                session.execute(text("BEGIN IMMEDIATE"))

                if self._require_clear:
                    self._require_clear_authorizations(session)

                authorization = self._build_authorization(
                    session,
                    binding,
                    correlation_result,
                    incident_response,
                )

                values = serialize_authorization(
                    authorization
                )

                record = ResponseAuthorizationRecord(
                    **values
                )

                session.add(record)
                session.flush()

                self._validate_storage_schema(session)

                self._fresh_claim_timestamp(
                    authorization.correlated_at
                )

                self._validate_dependencies()

                self._guard.validate_session(
                    self._manager,
                    session,
                )

                uncertainty = AuthorizationCommitUncertainError(
                    authorization
                )

                commit_attempted = True

                session.commit()

                commit_completed = True

                return authorization

            except BaseException as error:
                try:
                    session.rollback()

                except BaseException as rollback_error:
                    recovery_error = AuthorizationRollbackError(
                        error,
                        rollback_error,
                    )

                    if commit_attempted:
                        recovery_error.authorization_uncertainty = (
                            uncertainty
                        )

                        uncertainty.__cause__ = error

                    recovery_error.add_note(
                        "Transaction cleanup is uncertain; "
                        "automatic retry is prohibited."
                    )

                    if not isinstance(error, Exception):
                        error.authorization_rollback_failure = (
                            recovery_error
                        )

                        if commit_attempted:
                            error.authorization_uncertainty = (
                                uncertainty
                            )

                        error.add_note(
                            "Authorization rollback failed; "
                            "automatic retry is prohibited."
                        )

                        raise error from rollback_error

                    if not isinstance(rollback_error, Exception):
                        rollback_error.authorization_rollback_failure = (
                            recovery_error
                        )

                        if commit_attempted:
                            rollback_error.authorization_uncertainty = (
                                uncertainty
                            )

                        rollback_error.add_note(
                            "Authorization rollback interrupted; "
                            "automatic retry is prohibited."
                        )

                        raise

                    raise recovery_error from rollback_error

                if commit_attempted:
                    if isinstance(error, Exception):
                        raise uncertainty from error

                    error.add_note(
                        "Authorization commit outcome uncertain; "
                        "automatic retry is prohibited."
                    )

                    error.authorization_uncertainty = uncertainty
                    raise

                if isinstance(error, IntegrityError):
                    raise AuthorizationRepositoryError(
                        "Authorization storage constraint rejected claim"
                    ) from error

                if isinstance(error, SQLAlchemyError):
                    raise AuthorizationRepositoryError(
                        "Authorization transaction failed"
                    ) from error

                raise

        except BaseException as error:
            operation_error = error
            raise

        finally:
            try:
                session.close()

            except BaseException as cleanup_error:
                invalidation_error = None

                try:
                    session.invalidate()

                except BaseException as error:
                    invalidation_error = error

                recovery_error = AuthorizationSessionCleanupError(
                    cleanup_error,
                    operation_error=operation_error,
                    invalidation_error=invalidation_error,
                    authorization_uncertainty=(
                        uncertainty if commit_attempted else None
                    ),
                    commit_completed=commit_completed,
                )

                for interruption in (
                    operation_error,
                    cleanup_error,
                    invalidation_error,
                ):
                    if (
                        interruption is not None
                        and not isinstance(interruption, Exception)
                    ):
                        interruption.authorization_session_cleanup_failure = (
                            recovery_error
                        )

                        if commit_attempted:
                            interruption.authorization_uncertainty = (
                                uncertainty
                            )

                        interruption.add_note(
                            "Authorization session cleanup failed; "
                            "automatic retry is prohibited."
                        )

                        if interruption is cleanup_error:
                            raise

                        raise interruption

                raise recovery_error from cleanup_error


    def _reconcile_uncertain_claim(self, uncertainty):
        """Inspect an uncertain claim using a separate read transaction.

        Results describe a database snapshot only. They do not grant
        execution permission, establish event authenticity, or permit
        an automatic claim retry.
        """

        if type(uncertainty) is not AuthorizationCommitUncertainError:
            raise AuthorizationRepositoryError(
                "Valid commit uncertainty required"
            )

        try:
            attempted = deserialize_authorization(
                uncertainty.attempted_values
            )

            expected = serialize_authorization(attempted)

        except ResponseAuthorizationError as error:
            raise AuthorizationRepositoryError(
                "Invalid reconciliation snapshot"
            ) from error

        if (
            attempted.status != "claimed"
            or attempted.simulation_mode is not True
        ):
            raise AuthorizationRepositoryError(
                "Invalid reconciliation claim state"
            )

        self._validate_claim_freshness(
            attempted.correlated_at,
            attempted.claimed_at,
        )

        self._validate_dependencies()

        try:
            session = self._factory()

        except (SQLAlchemyError, DatabaseIdentityError) as error:
            raise AuthorizationRepositoryError(
                "Authorization reconciliation unavailable"
            ) from error

        operation_error = None

        try:
            try:
                session.execute(text("BEGIN"))

                self._validate_storage_schema(session)

                if (
                    session.new
                    or session.dirty
                    or session.deleted
                    or session.identity_map
                ):
                    raise AuthorizationRepositoryError(
                        "Clean reconciliation session required"
                    )

                rows = session.execute(
                    text(
                        "SELECT * "
                        "FROM main.response_authorizations "
                        "WHERE authorization_id = :authorization_id "
                        "OR event_id = :event_id "
                        "OR binding_id = :binding_id "
                        "OR event_fingerprint = :event_fingerprint "
                        "LIMIT 2"
                    ),
                    {
                        "authorization_id": expected[
                            "authorization_id"
                        ],
                        "event_id": expected["event_id"],
                        "binding_id": expected["binding_id"],
                        "event_fingerprint": expected[
                            "event_fingerprint"
                        ],
                    },
                ).mappings().all()

                if not rows:
                    outcome = "absent"

                else:
                    if len(rows) != 1:
                        raise AuthorizationRepositoryError(
                            "Conflicting reconciliation records"
                        )

                    stored = dict(rows[0])

                    if (
                        type(stored["simulation_mode"]) is not int
                        or stored["simulation_mode"] != 1
                    ):
                        raise AuthorizationRepositoryError(
                            "Invalid stored simulation state"
                        )

                    stored["simulation_mode"] = True

                    try:
                        persisted = deserialize_authorization(
                            stored
                        )

                    except ResponseAuthorizationError as error:
                        raise AuthorizationRepositoryError(
                            "Invalid persisted authorization"
                        ) from error

                    if (
                        persisted != attempted
                        or serialize_authorization(persisted)
                            != expected
                    ):
                        raise AuthorizationRepositoryError(
                            "Persisted authorization mismatch"
                        )

                    outcome = "matching"

                self._validate_storage_schema(session)

            except BaseException as error:
                operation_error = error

            try:
                session.rollback()

            except BaseException as rollback_error:
                if operation_error is None:
                    operation_error = rollback_error

                recovery_error = AuthorizationRollbackError(
                    operation_error,
                    rollback_error,
                )

                recovery_error.authorization_uncertainty = (
                    uncertainty
                )

                recovery_error.add_note(
                    "Reconciliation rollback failed; "
                    "automatic retry is prohibited."
                )

                if not isinstance(operation_error, Exception):
                    operation_error.authorization_rollback_failure = (
                        recovery_error
                    )
                    operation_error.authorization_uncertainty = (
                        uncertainty
                    )
                    operation_error.add_note(
                        "Reconciliation rollback failed; "
                        "automatic retry is prohibited."
                    )
                    raise operation_error

                if not isinstance(rollback_error, Exception):
                    rollback_error.authorization_rollback_failure = (
                        recovery_error
                    )
                    rollback_error.authorization_uncertainty = (
                        uncertainty
                    )
                    rollback_error.add_note(
                        "Reconciliation rollback interrupted; "
                        "automatic retry is prohibited."
                    )
                    raise

                raise recovery_error from rollback_error

            if operation_error is not None:
                if isinstance(
                    operation_error,
                    (SQLAlchemyError, DatabaseIdentityError),
                ):
                    raise AuthorizationRepositoryError(
                        "Authorization reconciliation unavailable"
                    ) from operation_error

                raise operation_error

        except BaseException as error:
            operation_error = error
            raise

        finally:
            try:
                session.close()

            except BaseException as cleanup_error:
                invalidation_error = None

                try:
                    session.invalidate()

                except BaseException as error:
                    invalidation_error = error

                recovery_error = AuthorizationSessionCleanupError(
                    cleanup_error,
                    operation_error=operation_error,
                    invalidation_error=invalidation_error,
                    authorization_uncertainty=uncertainty,
                    commit_completed=False,
                )

                for interruption in (
                    operation_error,
                    cleanup_error,
                    invalidation_error,
                ):
                    if (
                        interruption is not None
                        and not isinstance(interruption, Exception)
                    ):
                        interruption.authorization_session_cleanup_failure = (
                            recovery_error
                        )
                        interruption.authorization_uncertainty = (
                            uncertainty
                        )
                        interruption.add_note(
                            "Reconciliation session cleanup failed; "
                            "automatic retry is prohibited."
                        )

                        if interruption is cleanup_error:
                            raise

                        raise interruption

                raise recovery_error from cleanup_error

        try:
            self._validate_dependencies()

        except (SQLAlchemyError, DatabaseIdentityError) as error:
            raise AuthorizationRepositoryError(
                "Authorization reconciliation unavailable"
            ) from error

        return outcome

    def _apply_transition_in_session(
        self,
        session,
        snapshot,
    ):
        """Apply a status-only compare-and-swap in an owned transaction."""

        if type(snapshot) is not AuthorizationTransitionSnapshot:
            raise AuthorizationRepositoryError(
                "Valid transition snapshot required"
            )

        self._validate_storage_schema(session)

        if (
            session.new
            or session.dirty
            or session.deleted
            or session.identity_map
        ):
            raise AuthorizationRepositoryError(
                "Clean transition session required"
            )

        original = snapshot.original_values
        successor = snapshot.successor_values

        # Reconstruct and validate both canonical records.
        verified = AuthorizationTransitionSnapshot(
            deserialize_authorization(original),
            deserialize_authorization(successor),
        )

        if (
            verified.original_values != original
            or verified.successor_values != successor
        ):
            raise AuthorizationRepositoryError(
                "Transition snapshot mismatch"
            )

        table = ResponseAuthorizationRecord.__table__

        columns = tuple(
            column.name for column in table.columns
        )

        if (
            len(columns) != 14
            or set(columns) != set(original)
            or set(columns) != set(successor)
        ):
            raise AuthorizationRepositoryError(
                "Transition storage fields mismatch"
            )

        if {
            name for name in columns
            if original[name] != successor[name]
        } != {"status"}:
            raise AuthorizationRepositoryError(
                "Status-only transition required"
            )

        expected_values = {
            name: original[name]
            for name in columns
        }

        expected_values["simulation_mode"] = 1

        predicates = " AND ".join(
            f'"{name}" = :expected_{name}'
            for name in columns
        )

        parameters = {
            f"expected_{name}": value
            for name, value in expected_values.items()
        }

        parameters["next_status"] = successor["status"]

        result = session.execute(
            text(
                "UPDATE main.response_authorizations "
                "SET status = :next_status "
                "WHERE " + predicates
            ),
            parameters,
        )

        if result.rowcount != 1:
            raise AuthorizationRepositoryError(
                "Authorization transition compare-and-swap rejected"
            )

        rows = session.execute(
            text(
                "SELECT * FROM main.response_authorizations "
                "WHERE authorization_id = :authorization_id "
                "LIMIT 2"
            ),
            {
                "authorization_id":
                    successor["authorization_id"],
            },
        ).mappings().all()

        if len(rows) != 1:
            raise AuthorizationRepositoryError(
                "Transition successor record missing or ambiguous"
            )

        stored = dict(rows[0])

        if (
            type(stored["simulation_mode"]) is not int
            or stored["simulation_mode"] != 1
        ):
            raise AuthorizationRepositoryError(
                "Invalid stored transition simulation state"
            )

        stored["simulation_mode"] = True

        try:
            persisted = deserialize_authorization(stored)

        except ResponseAuthorizationError as error:
            raise AuthorizationRepositoryError(
                "Invalid persisted transition successor"
            ) from error

        if (
            persisted != verified.successor
            or serialize_authorization(persisted) != successor
        ):
            raise AuthorizationRepositoryError(
                "Persisted transition successor mismatch"
            )

        self._validate_storage_schema(session)

        return persisted

    def _transition_authorization(
        self,
        authorization,
        next_status,
    ):
        """Persist a restricted simulation lifecycle transition.

        Persistence does not establish execution ownership,
        event authenticity, or permission to execute a response.
        """
        from app.core.authorization_lifecycle import (
            AuthorizationLifecycleError,
            transition_authorization,
        )

        try:
            successor = transition_authorization(
                authorization,
                next_status,
            )

            snapshot = AuthorizationTransitionSnapshot(
                authorization,
                successor,
            )

        except (
            AuthorizationLifecycleError,
            AuthorizationTransitionRecoveryError,
            ResponseAuthorizationError,
        ) as error:
            raise AuthorizationRepositoryError(
                "Invalid authorization lifecycle transition"
            ) from error

        self._validate_dependencies()

        session = self._factory()
        commit_attempted = False
        commit_completed = False
        uncertainty = None
        operation_error = None

        try:
            try:
                session.execute(text("BEGIN IMMEDIATE"))

                successor = self._apply_transition_in_session(
                    session,
                    snapshot,
                )

                self._validate_dependencies()

                self._guard.validate_session(
                    self._manager,
                    session,
                )

                uncertainty = (
                    AuthorizationTransitionCommitUncertainError(
                        snapshot.original,
                        successor,
                    )
                )

                commit_attempted = True

                session.commit()

                commit_completed = True

                return successor

            except BaseException as error:
                try:
                    session.rollback()

                except BaseException as rollback_error:
                    recovery_error = AuthorizationRollbackError(
                        error,
                        rollback_error,
                    )

                    if commit_attempted:
                        recovery_error.authorization_uncertainty = (
                            uncertainty
                        )

                        uncertainty.__cause__ = error

                    recovery_error.add_note(
                        "Transaction cleanup is uncertain; "
                        "automatic retry is prohibited."
                    )

                    if not isinstance(error, Exception):
                        error.authorization_rollback_failure = (
                            recovery_error
                        )

                        if commit_attempted:
                            error.authorization_uncertainty = (
                                uncertainty
                            )

                        error.add_note(
                            "Authorization rollback failed; "
                            "automatic retry is prohibited."
                        )

                        raise error from rollback_error

                    if not isinstance(rollback_error, Exception):
                        rollback_error.authorization_rollback_failure = (
                            recovery_error
                        )

                        if commit_attempted:
                            rollback_error.authorization_uncertainty = (
                                uncertainty
                            )

                        rollback_error.add_note(
                            "Authorization rollback interrupted; "
                            "automatic retry is prohibited."
                        )

                        raise

                    raise recovery_error from rollback_error

                if commit_attempted:
                    if isinstance(error, Exception):
                        raise uncertainty from error

                    error.add_note(
                        "Authorization transition commit outcome uncertain; "
                        "automatic retry is prohibited."
                    )

                    error.authorization_uncertainty = uncertainty
                    raise

                if isinstance(error, IntegrityError):
                    raise AuthorizationRepositoryError(
                        "Authorization storage constraint rejected transition"
                    ) from error

                if isinstance(error, SQLAlchemyError):
                    raise AuthorizationRepositoryError(
                        "Authorization transition transaction failed"
                    ) from error

                raise

        except BaseException as error:
            operation_error = error
            raise

        finally:
            try:
                session.close()

            except BaseException as cleanup_error:
                invalidation_error = None

                try:
                    session.invalidate()

                except BaseException as error:
                    invalidation_error = error

                recovery_error = AuthorizationSessionCleanupError(
                    cleanup_error,
                    operation_error=operation_error,
                    invalidation_error=invalidation_error,
                    authorization_uncertainty=(
                        uncertainty if commit_attempted else None
                    ),
                    commit_completed=commit_completed,
                )

                for interruption in (
                    operation_error,
                    cleanup_error,
                    invalidation_error,
                ):
                    if (
                        interruption is not None
                        and not isinstance(interruption, Exception)
                    ):
                        interruption.authorization_session_cleanup_failure = (
                            recovery_error
                        )

                        if commit_attempted:
                            interruption.authorization_uncertainty = (
                                uncertainty
                            )

                        interruption.add_note(
                            "Authorization session cleanup failed; "
                            "automatic retry is prohibited."
                        )

                        if interruption is cleanup_error:
                            raise

                        raise interruption

                raise recovery_error from cleanup_error
