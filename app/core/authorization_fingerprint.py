"""Deterministic identity for validated committed behavior alerts.

This module performs structural validation and hashing only.
It does not authenticate events, verify database commits,
grant execution permission, or persist authorization claims.
"""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import PurePosixPath
import json


class AuthorizationFingerprintError(ValueError):
    """Invalid fingerprint identity input."""


DOMAIN = "rdrs.response.event.v1"

MAX_INTEGER = (1 << 63) - 1
MAX_PATH_LENGTH = 4096

ALERT_FIELDS = frozenset({
    "type",
    "file_path",
    "destination_path",
    "total_events",
    "modifications",
    "renames",
    "extension_changes",
    "simulation_mode",
})

BEHAVIOR_COUNTERS = {
    "rapid_modifications": "modifications",
    "mass_renames": "renames",
    "mass_extension_changes": "extension_changes",
}

COUNTER_FIELDS = (
    "total_events",
    "modifications",
    "renames",
    "extension_changes",
)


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
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
    ) as error:
        raise AuthorizationFingerprintError(
            "Invalid canonical serialization"
        ) from error


def _path(value):
    if (
        type(value) is not str
        or not value
        or len(value) > MAX_PATH_LENGTH
        or any(
            ord(character) < 32
            or 127 <= ord(character) <= 159
            or 0xD800 <= ord(character) <= 0xDFFF
            for character in value
        )
    ):
        raise AuthorizationFingerprintError(
            "Invalid identity path"
        )

    path = PurePosixPath(value)

    if (
        str(path) != value
        or ".." in path.parts
        or value.startswith("//")
    ):
        raise AuthorizationFingerprintError(
            "Noncanonical identity path"
        )

    return path


def _sandbox_path(value, root):
    path = _path(value)

    if path.is_absolute():
        if not path.is_relative_to(root):
            raise AuthorizationFingerprintError(
                "Identity path outside project"
            )

        path = path.relative_to(root)

    if (
        len(path.parts) < 3
        or path.parts[:2] != ("data", "sandbox")
    ):
        raise AuthorizationFingerprintError(
            "Identity path outside sandbox"
        )

    return path.as_posix()


def _timestamp(value):
    if (
        type(value) is not str
        or not value
        or len(value) > 64
    ):
        raise AuthorizationFingerprintError(
            "Invalid committed timestamp"
        )

    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise AuthorizationFingerprintError(
            "Invalid committed timestamp"
        ) from error

    if (
        parsed.tzinfo is not timezone.utc
        or parsed.isoformat() != value
    ):
        raise AuthorizationFingerprintError(
            "Noncanonical committed UTC timestamp"
        )

    return value


def _validate_alert(alert, root):
    if (
        type(alert) is not dict
        or any(type(key) is not str for key in alert)
        or set(alert) != ALERT_FIELDS
    ):
        raise AuthorizationFingerprintError(
            "Invalid committed alert schema"
        )

    if alert["simulation_mode"] is not True:
        raise AuthorizationFingerprintError(
            "Non-simulation alert rejected"
        )

    kind = alert["type"]

    if (
        type(kind) is not str
        or kind not in BEHAVIOR_COUNTERS
    ):
        raise AuthorizationFingerprintError(
            "Unsupported committed alert type"
        )

    source = _sandbox_path(alert["file_path"], root)

    destination = alert["destination_path"]

    if destination is not None:
        normalized = _sandbox_path(destination, root)

        if normalized == source:
            raise AuthorizationFingerprintError(
                "Identical source and destination"
            )

    for field in COUNTER_FIELDS:
        value = alert[field]

        if (
            type(value) is not int
            or not 0 <= value <= MAX_INTEGER
        ):
            raise AuthorizationFingerprintError(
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
        or alert[BEHAVIOR_COUNTERS[kind]] < 1
    ):
        raise AuthorizationFingerprintError(
            "Inconsistent behavior counters"
        )

    return dict(alert)


def fingerprint_committed_alert(
    *,
    project_root,
    incident_id,
    scope,
    scope_key,
    evidence_record,
    simulation_mode,
):
    """Hash one structurally validated committed alert identity.

    The caller must establish committed evidence authenticity,
    current alert binding, configured thresholds and freshness.
    Future repository integration must verify and claim the
    identity within the same database transaction.
    """

    if simulation_mode is not True:
        raise AuthorizationFingerprintError(
            "Simulation mode required"
        )

    if (
        type(incident_id) is not int
        or not 1 <= incident_id <= MAX_INTEGER
    ):
        raise AuthorizationFingerprintError(
            "Invalid incident identity"
        )

    root = _path(project_root)

    if not root.is_absolute() or root == PurePosixPath("/"):
        raise AuthorizationFingerprintError(
            "Invalid project root"
        )

    if type(scope) is not str or scope != "filesystem":
        raise AuthorizationFingerprintError(
            "Unsupported incident scope"
        )

    expected_scope = _canonical_json([
        str(root / "data/sandbox")
    ])

    if (
        type(scope_key) is not str
        or scope_key != expected_scope
    ):
        raise AuthorizationFingerprintError(
            "Invalid committed scope key"
        )

    if (
        type(evidence_record) is not dict
        or any(
            type(key) is not str
            for key in evidence_record
        )
        or set(evidence_record) != {"timestamp", "alert"}
    ):
        raise AuthorizationFingerprintError(
            "Invalid committed evidence record"
        )

    timestamp = _timestamp(
        evidence_record["timestamp"]
    )

    alert = _validate_alert(
        evidence_record["alert"],
        root,
    )

    payload = {
        "domain": DOMAIN,
        "incident_id": incident_id,
        "scope": scope,
        "scope_key": scope_key,
        "timestamp": timestamp,
        "alert": alert,
        "simulation_mode": True,
    }

    return sha256(
        _canonical_json(payload).encode("ascii")
    ).hexdigest()
