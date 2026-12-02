"""Structured simulation-only evidence audit events."""

import json

from hashlib import sha256

from app.core.evidence_metadata import EvidenceMetadata
from app.core.evidence_metadata_store import EvidenceMetadataStore
from app.core.logging_config import log_event
from app.core.response_manager import ResponseSecurityError


class EvidenceAuditLogger:
    """Emit secondary audit events for persisted metadata."""

    EVENT_TYPE = "evidence_collection"
    AUDIT_SCHEMA_VERSION = 1

    def __init__(self, config):
        if config.app.simulation_mode is not True:
            raise ResponseSecurityError(
                "Simulation mode required"
            )

        self.config = config
        self.store = EvidenceMetadataStore(config)

    def record_collection(self, record):
        """Validate persisted metadata and submit an audit event."""

        if self.config.app.simulation_mode is not True:
            raise ResponseSecurityError(
                "Simulation mode required"
            )

        if not isinstance(record, EvidenceMetadata):
            raise ResponseSecurityError(
                "Validated metadata required"
            )

        validated = EvidenceMetadata.model_validate_json(
            record.model_dump_json()
        )

        persisted = self.store.load(
            validated.evidence_id
        )

        if persisted != validated:
            raise ResponseSecurityError(
                "Persisted metadata mismatch"
            )

        metadata = persisted.model_dump(mode="json")

        canonical = json.dumps(
            metadata,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )

        event = {
            "audit_schema_version": self.AUDIT_SCHEMA_VERSION,
            "event_type": self.EVENT_TYPE,
            **metadata,
            "metadata_sha256": sha256(
                canonical.encode("utf-8")
            ).hexdigest(),
        }

        message = json.dumps(
            event,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )

        log_event("audit", message)

        return event
