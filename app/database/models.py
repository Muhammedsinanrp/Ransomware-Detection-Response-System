
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


def utc_now():
    return datetime.now(timezone.utc)


class FileEvent(Base):
    __tablename__ = "file_events"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    event_type: Mapped[str] = mapped_column(String(50))
    file_path: Mapped[str] = mapped_column(Text)
    destination_path: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    entropy: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )
    process_id: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )

    file_extension: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )


class ProcessRecord(Base):
    __tablename__ = "process_records"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    pid: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(255))
    executable: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    cpu_percent: Mapped[float] = mapped_column(
        Float, default=0.0
    )
    memory_percent: Mapped[float] = mapped_column(
        Float, default=0.0
    )

    parent_pid: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    create_time: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )
    write_bytes: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    severity: Mapped[str] = mapped_column(String(30))
    threat_score: Mapped[int] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(
        String(30), default="open"
    )
    simulation_mode: Mapped[bool] = mapped_column(
        Boolean, default=True
    )


    scope: Mapped[str | None] = mapped_column(
        String(30), nullable=True
    )
    scope_key: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    evidence_json: Mapped[str] = mapped_column(
        Text, default="[]", server_default="[]"
    )
    event_count: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1"
    )


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id"), nullable=True
    )
    severity: Mapped[str] = mapped_column(String(30))
    message: Mapped[str] = mapped_column(Text)
    acknowledged: Mapped[bool] = mapped_column(
        Boolean, default=False
    )


# Persistent simulation-only response authorization.
from sqlalchemy import Column, CheckConstraint, UniqueConstraint


class ResponseAuthorizationRecord(Base):
    """Persistent single-use response authorization claim."""

    __tablename__ = "response_authorizations"

    __table_args__ = (
        UniqueConstraint(
            "event_id",
            name="uq_response_authorization_event",
        ),
        UniqueConstraint(
            "binding_id",
            name="uq_response_authorization_binding",
        ),
        UniqueConstraint(
            "event_fingerprint",
            name="uq_response_authorization_fingerprint",
        ),
        CheckConstraint(
            "typeof(incident_event_count) = 'integer' "
            "AND incident_event_count > 0",
            name="ck_response_authorization_event_count",
        ),
        CheckConstraint(
            "simulation_mode = 1",
            name="ck_response_authorization_simulation",
        ),
        CheckConstraint(
            "status IN ('claimed', 'executing', 'completed', "
            "'failed', 'recovery_required')",
            name="ck_response_authorization_status",
        ),
        CheckConstraint(
            "length(event_fingerprint) = 64 "
            "AND event_fingerprint NOT GLOB '*[^0-9a-f]*'",
            name="ck_response_authorization_fingerprint",
        ),
        CheckConstraint(
            "length(correlation_sha256) = 64 "
            "AND correlation_sha256 NOT GLOB '*[^0-9a-f]*'",
            name="ck_response_authorization_correlation",
        ),
        CheckConstraint(
            "authorization_id <> event_id "
            "AND authorization_id <> binding_id "
            "AND event_id <> binding_id",
            name="ck_response_authorization_distinct_ids",
        ),
    )

    authorization_id = Column(
        String(36), primary_key=True, nullable=False
    )

    event_id = Column(String(36), nullable=False)

    binding_id = Column(String(36), nullable=False)

    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    incident_event_count = Column(Integer, nullable=False)

    event_fingerprint = Column(String(64), nullable=False)

    correlation_sha256 = Column(String(64), nullable=False)

    source_relative_path = Column(Text, nullable=False)

    source_signature = Column(Text, nullable=False)

    observed_at = Column(String(32), nullable=False)

    correlated_at = Column(String(32), nullable=False)

    claimed_at = Column(String(32), nullable=False)

    status = Column(String(32), nullable=False)

    simulation_mode = Column(Boolean, nullable=False)


class ThreatScore(Base):
    """Historical threat score for simulation telemetry."""

    __tablename__ = "threat_scores"

    __table_args__ = (
        CheckConstraint(
            "score >= 0 AND score <= 100",
            name="ck_threat_score_range",
        ),
        CheckConstraint(
            "simulation_mode = 1",
            name="ck_threat_score_simulation",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True
    )
    fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True, unique=True, index=True
    )
    score: Mapped[int] = mapped_column(Integer)
    severity: Mapped[str] = mapped_column(String(30))
    scope: Mapped[str] = mapped_column(String(30))
    scope_key: Mapped[str] = mapped_column(Text)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id"), nullable=True, index=True
    )
    indicators_json: Mapped[str] = mapped_column(
        Text, default="[]", server_default="[]"
    )
    simulation_mode: Mapped[bool] = mapped_column(
        Boolean, default=True
    )


class DetectionReceipt(Base):
    """Committed simulation detection identity mapping."""

    __tablename__ = "detection_receipts"

    __table_args__ = (
        CheckConstraint(
            "length(incoming_fingerprint) = 64 "
            "AND incoming_fingerprint NOT GLOB '*[^0-9a-f]*'",
            name="ck_detection_receipt_incoming",
        ),
        CheckConstraint(
            "length(effective_fingerprint) = 64 "
            "AND effective_fingerprint NOT GLOB '*[^0-9a-f]*'",
            name="ck_detection_receipt_effective",
        ),
        CheckConstraint(
            "outcome IN ('persisted', 'merged')",
            name="ck_detection_receipt_outcome",
        ),
        CheckConstraint(
            "simulation_mode = 1",
            name="ck_detection_receipt_simulation",
        ),
        CheckConstraint(
            "(outcome = 'persisted' AND "
            "incoming_fingerprint = effective_fingerprint) "
            "OR (outcome = 'merged' AND "
            "incoming_fingerprint <> effective_fingerprint "
            "AND incident_id IS NOT NULL)",
            name="ck_detection_receipt_identity",
        ),
    )

    incoming_fingerprint: Mapped[str] = mapped_column(
        String(64), primary_key=True, nullable=False
    )

    effective_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False
    )

    outcome: Mapped[str] = mapped_column(
        String(30), nullable=False
    )

    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )

    committed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    simulation_mode: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )



class DetectionPending(Base):
    """Singleton durable simulation detection recovery identity."""

    __tablename__ = "detection_pending"

    __table_args__ = (
        CheckConstraint(
            "id = 1",
            name="ck_detection_pending_singleton",
        ),
        CheckConstraint(
            "length(fingerprint) = 64 "
            "AND fingerprint NOT GLOB '*[^0-9a-f]*'",
            name="ck_detection_pending_fingerprint",
        ),
        CheckConstraint(
            "simulation_mode = 1",
            name="ck_detection_pending_simulation",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=False,
        nullable=False,
    )

    fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    simulation_mode: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
