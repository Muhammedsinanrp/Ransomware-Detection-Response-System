"""Security regression tests for deterministic authorization identity."""

from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import json

import pytest

from app.core.authorization_fingerprint import (
    AuthorizationFingerprintError,
    MAX_INTEGER,
    _canonical_json,
    fingerprint_committed_alert,
)


TIMESTAMP = "2026-11-30T09:00:00+00:00"

ALERT_TYPES = (
    "rapid_modifications",
    "mass_renames",
    "mass_extension_changes",
)

COUNTER_FIELDS = (
    "total_events",
    "modifications",
    "renames",
    "extension_changes",
)

INVALID_PATHS = (
    "",
    123,
    "data/sandbox",
    "data/sandbox/../outside.txt",
    "data/sandbox/./sample.txt",
    "data//sandbox/sample.txt",
    "data/quarantine/sample.txt",
    "data/sandbox/sample.txt/",
    "/etc/passwd",
    "//tmp/sample.txt",
    "data/sandbox/a" + chr(0) + "b",
    "data/sandbox/a" + chr(10) + "b",
    "data/sandbox/a" + chr(127),
    "data/sandbox/a" + chr(159),
    "data/sandbox/a" + chr(0xD800),
    "data/sandbox/" + "a" * 4096,
)


@pytest.fixture
def identity(tmp_path):
    root = Path.cwd().resolve()

    assert not tmp_path.resolve().is_relative_to(root)
    assert not tmp_path.resolve().is_relative_to(
        Path("/home/kali/rdrs")
    )

    arguments = {
        "project_root": str(tmp_path),
        "incident_id": 1,
        "scope": "filesystem",
        "scope_key": json.dumps(
            [str(tmp_path / "data/sandbox")],
            separators=(",", ":"),
            ensure_ascii=True,
        ),
        "evidence_record": {
            "timestamp": TIMESTAMP,
            "alert": {
                "type": "mass_renames",
                "file_path": "data/sandbox/sample.txt",
                "destination_path":
                    "data/sandbox/sample.simulated",
                "total_events": 30,
                "modifications": 20,
                "renames": 10,
                "extension_changes": 10,
                "simulation_mode": True,
            },
        },
        "simulation_mode": True,
    }

    yield arguments

    assert not list(tmp_path.iterdir())


def calculate(identity):
    return fingerprint_committed_alert(**identity)


def alert_of(identity):
    return identity["evidence_record"]["alert"]


def reject(identity, message=None):
    original = deepcopy(identity)

    with pytest.raises(
        AuthorizationFingerprintError
    ) as captured:
        calculate(identity)

    if message is not None:
        assert str(captured.value) == message

    assert identity == original


def test_reference_digest(identity):
    original = deepcopy(identity)

    payload = {
        "domain": "rdrs.response.event.v1",
        "incident_id": identity["incident_id"],
        "scope": identity["scope"],
        "scope_key": identity["scope_key"],
        "timestamp": TIMESTAMP,
        "alert": alert_of(identity),
        "simulation_mode": True,
    }

    expected = sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    ).hexdigest()

    result = calculate(identity)

    assert result == expected
    assert len(result) == 64
    assert all(c in "0123456789abcdef" for c in result)
    assert calculate(identity) == result
    assert identity == original


def test_dictionary_order_independence(identity):
    expected = calculate(identity)

    reordered = deepcopy(identity)

    reordered["evidence_record"]["alert"] = dict(
        reversed(list(alert_of(reordered).items()))
    )

    reordered["evidence_record"] = dict(
        reversed(
            list(reordered["evidence_record"].items())
        )
    )

    assert calculate(reordered) == expected


@pytest.mark.parametrize("kind", ALERT_TYPES)
def test_supported_alert_types(identity, kind):
    alert_of(identity)["type"] = kind
    assert len(calculate(identity)) == 64


@pytest.mark.parametrize(
    "value",
    [1, MAX_INTEGER],
)
def test_incident_identity_boundaries(identity, value):
    identity["incident_id"] = value
    assert len(calculate(identity)) == 64


def test_optional_destination(identity):
    alert_of(identity)["destination_path"] = None
    assert len(calculate(identity)) == 64


def test_incident_identity_sensitivity(identity):
    expected = calculate(identity)
    identity["incident_id"] = 2
    assert calculate(identity) != expected


def test_timestamp_sensitivity(identity):
    expected = calculate(identity)

    identity["evidence_record"]["timestamp"] = (
        "2026-11-30T09:00:01+00:00"
    )

    assert calculate(identity) != expected


@pytest.mark.parametrize(
    "field,value",
    [
        ("type", "mass_extension_changes"),
        ("file_path", "data/sandbox/other.txt"),
        ("destination_path", "data/sandbox/other.simulated"),
        ("total_events", 31),
        ("modifications", 19),
        ("renames", 9),
        ("extension_changes", 9),
    ],
)
def test_alert_identity_sensitivity(identity, field, value):
    expected = calculate(identity)

    alert = alert_of(identity)
    alert[field] = value

    if field == "renames":
        alert["extension_changes"] = 9

    assert calculate(identity) != expected


@pytest.mark.parametrize(
    "value",
    [False, None, 0, 1, "true"],
)
@pytest.mark.parametrize("location", ["identity", "alert"])
def test_simulation_enforcement(identity, value, location):
    target = (
        identity
        if location == "identity"
        else alert_of(identity)
    )

    target["simulation_mode"] = value
    reject(identity)


@pytest.mark.parametrize(
    "value",
    [None, True, False, 0, -1, 1.0, "1", MAX_INTEGER + 1],
)
def test_invalid_incident_identity(identity, value):
    identity["incident_id"] = value
    reject(identity, "Invalid incident identity")


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        123,
        "/",
        "relative/project",
        "/tmp/../project",
        "//tmp/project",
        "/tmp/project/",
        "/tmp//project",
    ],
)
def test_invalid_project_root(identity, value):
    identity["project_root"] = value
    reject(identity)


@pytest.mark.parametrize(
    "value",
    [None, "", 1, "process", "FILESYSTEM"],
)
def test_invalid_scope(identity, value):
    identity["scope"] = value
    reject(identity, "Unsupported incident scope")


@pytest.mark.parametrize(
    "value",
    [None, [], "", "[]", "[\"data/sandbox\"]"],
)
def test_invalid_scope_key(identity, value):
    identity["scope_key"] = value
    reject(identity, "Invalid committed scope key")


def test_noncanonical_scope_key(identity):
    identity["scope_key"] += " "
    reject(identity, "Invalid committed scope key")


@pytest.mark.parametrize(
    "value",
    [None, [], {}, "record", {"timestamp": TIMESTAMP}],
)
def test_invalid_evidence_record(identity, value):
    identity["evidence_record"] = value
    reject(identity, "Invalid committed evidence record")


def test_missing_evidence_timestamp(identity):
    del identity["evidence_record"]["timestamp"]
    reject(identity, "Invalid committed evidence record")


def test_extra_evidence_field(identity):
    identity["evidence_record"]["extra"] = True
    reject(identity, "Invalid committed evidence record")


def test_nonstring_evidence_key(identity):
    identity["evidence_record"][1] = True
    reject(identity, "Invalid committed evidence record")


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "",
        "invalid-date",
        "2026-11-30T09:00:00",
        "2026-11-30T09:00:00Z",
        "2026-11-30T09:00:00+05:30",
        "2026-11-30 09:00:00+00:00",
        "2026-11-30T09:00:00.000000+00:00",
        "a" * 65,
    ],
)
def test_invalid_timestamp(identity, value):
    identity["evidence_record"]["timestamp"] = value
    reject(identity)


@pytest.mark.parametrize(
    "value",
    [None, [], {}, "alert"],
)
def test_invalid_alert_container(identity, value):
    identity["evidence_record"]["alert"] = value
    reject(identity, "Invalid committed alert schema")


@pytest.mark.parametrize(
    "field",
    [
        "type",
        "file_path",
        "destination_path",
        "total_events",
        "modifications",
        "renames",
        "extension_changes",
        "simulation_mode",
    ],
)
def test_missing_alert_field(identity, field):
    del alert_of(identity)[field]
    reject(identity, "Invalid committed alert schema")


@pytest.mark.parametrize("key", ["extra", 1])
def test_unexpected_alert_key(identity, key):
    alert_of(identity)[key] = True
    reject(identity, "Invalid committed alert schema")


@pytest.mark.parametrize(
    "value",
    [None, 1, "", "cpu_spike", "high_entropy", "unknown"],
)
def test_invalid_alert_type(identity, value):
    alert_of(identity)["type"] = value
    reject(identity, "Unsupported committed alert type")


@pytest.mark.parametrize("value", INVALID_PATHS)
@pytest.mark.parametrize(
    "field",
    ["file_path", "destination_path"],
)
def test_invalid_sandbox_paths(identity, field, value):
    alert_of(identity)[field] = value
    reject(identity)


def test_null_source_path(identity):
    alert_of(identity)["file_path"] = None
    reject(identity, "Invalid identity path")


@pytest.mark.parametrize("absolute", [False, True])
def test_identical_source_destination(identity, absolute):
    alert = alert_of(identity)

    source = alert["file_path"]

    if absolute:
        source = str(
            Path(identity["project_root"]) / source
        )

    alert["destination_path"] = source

    reject(identity, "Identical source and destination")


@pytest.mark.parametrize("field", COUNTER_FIELDS)
@pytest.mark.parametrize(
    "value",
    [None, True, False, -1, 1.0, "1", MAX_INTEGER + 1],
)
def test_invalid_counter(identity, field, value):
    alert_of(identity)[field] = value
    reject(identity, "Invalid behavior counter: " + field)


@pytest.mark.parametrize(
    "field,value",
    [
        ("total_events", 0),
        ("total_events", 29),
        ("modifications", 21),
        ("extension_changes", 11),
    ],
)
def test_inconsistent_counters(identity, field, value):
    alert_of(identity)[field] = value
    reject(identity, "Inconsistent behavior counters")


@pytest.mark.parametrize(
    "kind,field",
    [
        ("rapid_modifications", "modifications"),
        ("mass_renames", "renames"),
        ("mass_extension_changes", "extension_changes"),
    ],
)
def test_zero_required_counter(identity, kind, field):
    alert = alert_of(identity)
    alert["type"] = kind
    alert[field] = 0

    if field == "renames":
        alert["extension_changes"] = 0

    reject(identity, "Inconsistent behavior counters")


def test_absolute_path_representation(identity):
    expected = calculate(identity)

    alert = alert_of(identity)

    alert["file_path"] = str(
        Path(identity["project_root"]) / alert["file_path"]
    )

    assert calculate(identity) != expected


def test_unicode_sandbox_path(identity):
    alert_of(identity)["file_path"] = (
        "data/sandbox/" + chr(0x0D15) + ".txt"
    )

    assert len(calculate(identity)) == 64


def test_threshold_validation_is_upstream(identity):
    alert = alert_of(identity)
    alert["renames"] = 1
    alert["extension_changes"] = 1

    assert len(calculate(identity)) == 64


def test_wall_clock_freshness_is_upstream(identity):
    identity["evidence_record"]["timestamp"] = (
        "2099-01-01T00:00:00+00:00"
    )

    assert len(calculate(identity)) == 64


@pytest.mark.parametrize(
    "value",
    [object(), float("nan"), float("inf")],
)
def test_canonical_serialization_rejection(value):
    with pytest.raises(
        AuthorizationFingerprintError,
        match="Invalid canonical serialization",
    ):
        _canonical_json(value)


def test_circular_serialization_rejection():
    value = []
    value.append(value)

    with pytest.raises(
        AuthorizationFingerprintError,
        match="Invalid canonical serialization",
    ):
        _canonical_json(value)
