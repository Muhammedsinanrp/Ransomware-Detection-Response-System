"""Permanent validation tests for forensic evidence metadata."""

from datetime import datetime, timezone, timedelta
from hashlib import sha256
from uuid import uuid1, uuid4

import pytest
from pydantic import ValidationError

from app.core.evidence_metadata import EvidenceMetadata


DIGEST = sha256(b"Harmless metadata test").hexdigest()
MAX_BYTES = 25 * 1024**2


@pytest.fixture
def valid_data():
    return {
        "evidence_id": uuid4(),
        "incident_id": 1,
        "source_relative_path": "data/sandbox/sample.txt",
        "evidence_name": f"{DIGEST}.bin",
        "sha256": DIGEST,
        "size_bytes": 22,
        "collected_at": datetime.now(timezone.utc),
        "action": "evidence_preserved",
        "simulation_mode": True,
    }


def test_valid_metadata(valid_data):
    record = EvidenceMetadata(**valid_data)

    assert record.evidence_id == valid_data["evidence_id"]
    assert record.incident_id == 1
    assert record.schema_version == 1
    assert record.sha256 == DIGEST
    assert record.simulation_mode is True


def test_json_round_trip(valid_data):
    record = EvidenceMetadata(**valid_data)

    restored = EvidenceMetadata.model_validate_json(
        record.model_dump_json()
    )

    assert restored == record


def test_legacy_uuid_filename(valid_data):
    valid_data["evidence_name"] = f"{uuid4().hex}.bin"

    record = EvidenceMetadata(**valid_data)

    assert len(record.evidence_name) == 36


def test_reused_evidence(valid_data):
    valid_data["action"] = "evidence_reused"

    record = EvidenceMetadata(**valid_data)

    assert record.action == "evidence_reused"
    assert record.evidence_name == f"{DIGEST}.bin"


def test_optional_incident(valid_data):
    valid_data.pop("incident_id")

    assert EvidenceMetadata(**valid_data).incident_id is None


def test_default_simulation_mode(valid_data):
    valid_data.pop("simulation_mode")

    assert EvidenceMetadata(**valid_data).simulation_mode is True


def test_frozen_metadata(valid_data):
    record = EvidenceMetadata(**valid_data)

    with pytest.raises(ValidationError):
        record.incident_id = 2


@pytest.mark.parametrize("size", [0, 1, MAX_BYTES])
def test_valid_size_boundaries(valid_data, size):
    valid_data["size_bytes"] = size

    assert EvidenceMetadata(**valid_data).size_bytes == size


def test_timezone_normalization(valid_data):
    offset = timezone(timedelta(hours=5, minutes=30))

    timestamp = datetime(
        2026, 11, 27, 10, 30, tzinfo=offset
    )

    valid_data["collected_at"] = timestamp
    record = EvidenceMetadata(**valid_data)

    assert record.collected_at == datetime(
        2026, 11, 27, 5, 0, tzinfo=timezone.utc
    )

    assert record.collected_at.tzinfo == timezone.utc


@pytest.mark.parametrize("path", [
    "data/sandbox/file.txt",
    "data/sandbox/nested/file.txt",
    "data/sandbox/file with spaces.txt",
    "data/sandbox/" + "a" * 4083,
])
def test_valid_source_paths(valid_data, path):
    valid_data["source_relative_path"] = path

    assert EvidenceMetadata(
        **valid_data
    ).source_relative_path == path


@pytest.mark.parametrize("path", [
    "",
    "   ",
    "/etc/passwd",
    "data/sandbox/../outside.txt",
    "data/outside/file.txt",
    "outside/file.txt",
    "data/sandbox",
    "data/sandbox/",
    "data/sandbox//file.txt",
    "data/sandbox/./file.txt",
    "data/sandbox/file.txt/",
    "data/sandbox/file" + chr(0),
    "data/sandbox/file" + chr(10),
    "data/sandbox/file" + chr(127),
    "data/sandbox/" + "a" * 4084,
])
def test_invalid_source_paths(valid_data, path):
    valid_data["source_relative_path"] = path

    with pytest.raises(ValidationError):
        EvidenceMetadata(**valid_data)


@pytest.mark.parametrize("field,value", [
    ("evidence_id", uuid1()),
    ("evidence_id", str(uuid4())),
    ("evidence_id", None),
    ("incident_id", 0),
    ("incident_id", -1),
    ("incident_id", True),
    ("incident_id", "1"),
    ("evidence_name", "../file.bin"),
    ("evidence_name", "sample.txt"),
    ("evidence_name", "a" * 31 + ".bin"),
    ("evidence_name", "A" * 64 + ".bin"),
    ("sha256", "a" * 63),
    ("sha256", "a" * 65),
    ("sha256", "g" * 64),
    ("sha256", DIGEST.upper()),
    ("size_bytes", -1),
    ("size_bytes", MAX_BYTES + 1),
    ("size_bytes", "22"),
    ("size_bytes", True),
    ("size_bytes", 1.5),
    ("simulation_mode", False),
    ("simulation_mode", 1),
    ("simulation_mode", "true"),
    ("simulation_mode", None),
    ("schema_version", 2),
    ("schema_version", "1"),
    ("action", "evidence_deleted"),
    ("collected_at", datetime(2026, 11, 27)),
    ("collected_at", "2026-11-27T00:00:00Z"),
])
def test_invalid_fields(valid_data, field, value):
    valid_data[field] = value

    with pytest.raises(ValidationError):
        EvidenceMetadata(**valid_data)


def test_unknown_field_rejected(valid_data):
    valid_data["unexpected"] = True

    with pytest.raises(ValidationError):
        EvidenceMetadata(**valid_data)


def test_digest_filename_mismatch(valid_data):
    valid_data["evidence_name"] = "0" * 64 + ".bin"

    with pytest.raises(
        ValidationError,
        match="Evidence digest mismatch",
    ):
        EvidenceMetadata(**valid_data)


def test_invalid_reused_identity(valid_data):
    valid_data["action"] = "evidence_reused"
    valid_data["evidence_name"] = f"{uuid4().hex}.bin"

    with pytest.raises(
        ValidationError,
        match="Invalid reused evidence identity",
    ):
        EvidenceMetadata(**valid_data)


@pytest.mark.parametrize("field", [
    "evidence_id",
    "source_relative_path",
    "evidence_name",
    "sha256",
    "size_bytes",
    "collected_at",
    "action",
])
def test_required_fields(valid_data, field):
    valid_data.pop(field)

    with pytest.raises(ValidationError):
        EvidenceMetadata(**valid_data)


@pytest.mark.parametrize("mode", ["python", "json"])
@pytest.mark.parametrize(
    "version",
    [1, True, False, 1.0, 0, 2, "1", None],
    ids=[
        "integer-one",
        "boolean-true",
        "boolean-false",
        "float-one",
        "integer-zero",
        "integer-two",
        "string-one",
        "null",
    ],
)
def test_strict_schema_version(valid_data, mode, version):
    import json

    def validate():
        if mode == "python":
            return EvidenceMetadata(
                **dict(valid_data, schema_version=version)
            )

        payload = EvidenceMetadata(
            **valid_data
        ).model_dump(mode="json")

        payload["schema_version"] = version

        return EvidenceMetadata.model_validate_json(
            json.dumps(payload)
        )

    if type(version) is int and version == 1:
        record = validate()
        assert type(record.schema_version) is int
        assert record.schema_version == 1
    else:
        with pytest.raises(
            ValidationError,
            match="Integer schema version 1 required",
        ):
            validate()
