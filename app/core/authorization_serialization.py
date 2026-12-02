"""Canonical serialization for simulation-only authorization records.

Serialization does not establish authenticity, persistence,
or permission to execute a response.
"""

import json
from dataclasses import fields
from datetime import datetime
from uuid import UUID

from app.core.response_authorization import (
    ResponseAuthorization,
    ResponseAuthorizationError,
)


FIELD_NAMES = tuple(
    field.name for field in fields(ResponseAuthorization)
)

UUID_FIELDS = (
    "authorization_id",
    "event_id",
    "binding_id",
)

TIMESTAMP_FIELDS = (
    "observed_at",
    "correlated_at",
    "claimed_at",
)

MAX_SIGNATURE_LENGTH = 512


def serialize_authorization(authorization):
    """Return canonical database values from a validated record."""

    if type(authorization) is not ResponseAuthorization:
        raise ResponseAuthorizationError(
            "Invalid authorization record type"
        )

    values = {
        name: getattr(authorization, name)
        for name in FIELD_NAMES
    }

    validated = ResponseAuthorization(**values)

    for name in UUID_FIELDS:
        values[name] = str(getattr(validated, name))

    for name in TIMESTAMP_FIELDS:
        values[name] = getattr(
            validated, name
        ).isoformat(timespec="microseconds")

    try:
        signature = json.dumps(
            validated.source_signature,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (ValueError, TypeError, OverflowError) as error:
        raise ResponseAuthorizationError(
            "Invalid authorization signature encoding"
        ) from error

    if len(signature) > MAX_SIGNATURE_LENGTH:
        raise ResponseAuthorizationError(
            "Authorization signature exceeds storage limit"
        )

    values["source_signature"] = signature

    return values


def deserialize_authorization(record):
    """Reconstruct and validate a canonical database record."""

    if type(record) is not dict:
        raise ResponseAuthorizationError(
            "Authorization storage record must be a dictionary"
        )

    if set(record) != set(FIELD_NAMES):
        raise ResponseAuthorizationError(
            "Unexpected authorization storage fields"
        )

    values = record.copy()

    try:
        for name in UUID_FIELDS:
            raw = values[name]

            if type(raw) is not str or len(raw) != 36:
                raise ValueError("Invalid UUID encoding")

            parsed = UUID(raw)

            if str(parsed) != raw:
                raise ValueError("Noncanonical UUID encoding")

            values[name] = parsed

        for name in TIMESTAMP_FIELDS:
            raw = values[name]

            if type(raw) is not str or len(raw) != 32:
                raise ValueError("Invalid timestamp encoding")

            parsed = datetime.fromisoformat(raw)

            if parsed.isoformat(timespec="microseconds") != raw:
                raise ValueError("Noncanonical timestamp encoding")

            values[name] = parsed

        raw_signature = values["source_signature"]

        if (
            type(raw_signature) is not str
            or not 1 <= len(raw_signature) <= MAX_SIGNATURE_LENGTH
        ):
            raise ValueError("Invalid signature encoding")

        signature = json.loads(raw_signature)

        if (
            type(signature) is not list
            or len(signature) != 7
            or any(type(item) is not int for item in signature)
        ):
            raise ValueError("Invalid signature structure")

        values["source_signature"] = tuple(signature)

    except (ValueError, TypeError, OverflowError, RecursionError) as error:
        raise ResponseAuthorizationError(
            "Invalid authorization storage encoding"
        ) from error

    authorization = ResponseAuthorization(**values)

    if serialize_authorization(authorization) != record:
        raise ResponseAuthorizationError(
            "Noncanonical authorization storage record"
        )

    return authorization
