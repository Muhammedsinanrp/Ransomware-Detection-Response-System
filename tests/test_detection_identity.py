"""Tests for deterministic detection identities."""

import json
from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from app.database.detection_identity import detection_fingerprint


def sample():
    timestamp = datetime(
        2026, 12, 2, 10, 0,
        tzinfo=timezone.utc,
    )

    return {
        "scope": "filesystem",
        "scope_key": json.dumps(["/sandbox"]),
        "timestamp": timestamp,
        "score": 25,
        "severity": "low",
        "evidence_json": json.dumps([
            {
                "timestamp": timestamp.isoformat(),
                "alert": {
                    "type": "high_entropy",
                    "entropy": 8.0,
                    "file_path": "/sandbox/test.txt",
                    "simulation_mode": True,
                },
            },
        ]),
    }


def test_fingerprint_format():
    value = detection_fingerprint(sample())

    assert len(value) == 64
    assert all(c in "0123456789abcdef" for c in value)


def test_identical_observations():
    data = sample()

    assert detection_fingerprint(data) == detection_fingerprint(
        deepcopy(data)
    )


def test_input_not_modified():
    data = sample()
    original = deepcopy(data)

    detection_fingerprint(data)

    assert data == original


def test_json_format_independence():
    data = sample()
    modified = deepcopy(data)

    for field in ("scope_key", "evidence_json"):
        modified[field] = json.dumps(
            json.loads(data[field]),
            indent=4,
            sort_keys=True,
        )

    assert detection_fingerprint(data) == detection_fingerprint(
        modified
    )


def test_timezone_normalization():
    data = sample()
    modified = deepcopy(data)

    offset = timezone(timedelta(hours=5, minutes=30))

    modified["timestamp"] = data["timestamp"].astimezone(offset)

    evidence = json.loads(modified["evidence_json"])

    evidence[0]["timestamp"] = modified["timestamp"].isoformat()

    modified["evidence_json"] = json.dumps(evidence)

    assert detection_fingerprint(data) == detection_fingerprint(
        modified
    )


def test_evidence_order_independence():
    data = sample()
    evidence = json.loads(data["evidence_json"])

    second = deepcopy(evidence[0])
    second["alert"]["type"] = "rapid_modifications"

    evidence.append(second)

    data["evidence_json"] = json.dumps(evidence)

    modified = deepcopy(data)
    modified["evidence_json"] = json.dumps(evidence[::-1])

    assert detection_fingerprint(data) == detection_fingerprint(
        modified
    )


@pytest.mark.parametrize("field,value", [
    ("score", 40),
    ("severity", "warning"),
    ("scope", "process"),
    ("scope_key", '["/other"]'),
    (
        "timestamp",
        datetime(2026, 12, 2, 10, 1, tzinfo=timezone.utc),
    ),
])
def test_distinct_observation(field, value):
    data = sample()
    modified = deepcopy(data)
    modified[field] = value

    assert detection_fingerprint(data) != detection_fingerprint(
        modified
    )


def test_distinct_evidence():
    data = sample()
    modified = deepcopy(data)

    evidence = json.loads(modified["evidence_json"])
    evidence[0]["alert"]["file_path"] = "/sandbox/other.txt"

    modified["evidence_json"] = json.dumps(evidence)

    assert detection_fingerprint(data) != detection_fingerprint(
        modified
    )


@pytest.mark.parametrize("field,value", [
    ("score", -1),
    ("score", 101),
    ("score", True),
    ("score", 25.0),
    ("scope", "invalid"),
    ("severity", "invalid"),
    ("scope_key", "[]"),
    ("scope_key", "{}"),
    ("scope_key", "invalid"),
    ("evidence_json", "[]"),
    ("evidence_json", "{}"),
    ("evidence_json", "invalid"),
    ("timestamp", None),
    ("timestamp", datetime(2026, 12, 2)),
])
def test_invalid_data(field, value):
    data = sample()
    data[field] = value

    with pytest.raises(ValueError):
        detection_fingerprint(data)


@pytest.mark.parametrize("record", [
    None,
    {},
    {"alert": None},
    {"alert": {"simulation_mode": False}},
    {"alert": {"simulation_mode": True}},
    {
        "alert": {"simulation_mode": True},
        "timestamp": "2026-12-02T10:00:00",
    },
])
def test_invalid_evidence(record):
    data = sample()
    data["evidence_json"] = json.dumps([record])

    with pytest.raises(ValueError):
        detection_fingerprint(data)


def test_invalid_container():
    with pytest.raises(TypeError):
        detection_fingerprint([])


def test_nonfinite_evidence():
    data = sample()
    evidence = json.loads(data["evidence_json"])
    evidence[0]["alert"]["entropy"] = float("nan")

    data["evidence_json"] = json.dumps(evidence)

    with pytest.raises(ValueError):
        detection_fingerprint(data)
