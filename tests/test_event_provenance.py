"""Security regression tests for immutable event observations."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import stat
import pytest

from app.core.event_provenance import (
    EventObservation,
    EventProvenanceError,
)
from app.core.response_manager import ResponseManager


SOURCE = "data/sandbox/sample.txt"
DESTINATION = "data/sandbox/renamed.txt"

NOW = datetime(
    2026, 11, 28, 8, 0, 0,
    tzinfo=timezone.utc,
)

SIGNATURE = (
    2049,
    12345,
    stat.S_IFREG | 0o600,
    1,
    128,
    1700000000000000000,
    1700000000000000000,
)


@pytest.fixture
def observation_factory():
    def build(**changes):
        values = {
            "event_id": uuid4(),
            "event_type": "created",
            "observed_at": NOW,
            "source_relative_path": SOURCE,
            "destination_relative_path": None,
            "observed_relative_path": SOURCE,
            "source_signature": SIGNATURE,
            "simulation_mode": True,
        }

        values.update(changes)
        return EventObservation(**values)

    return build


@pytest.mark.parametrize(
    "event_type",
    ["created", "modified"],
)
def test_valid_source_event(observation_factory, event_type):
    record = observation_factory(event_type=event_type)

    assert record.event_type == event_type
    assert record.source_relative_path == SOURCE
    assert record.observed_relative_path == SOURCE
    assert record.destination_relative_path is None
    assert record.source_signature == SIGNATURE
    assert record.event_id.version == 4
    assert record.simulation_mode is True


def test_valid_moved_event(observation_factory):
    record = observation_factory(
        event_type="moved",
        destination_relative_path=DESTINATION,
        observed_relative_path=DESTINATION,
    )

    assert record.source_relative_path == SOURCE
    assert record.destination_relative_path == DESTINATION
    assert record.observed_relative_path == DESTINATION


@pytest.mark.parametrize("offset", [-12, -5, 0, 5.5, 14])
def test_timestamp_normalization(observation_factory, offset):
    value = NOW.astimezone(
        timezone(timedelta(hours=offset))
    )

    record = observation_factory(observed_at=value)

    assert record.observed_at == NOW
    assert record.observed_at.tzinfo is timezone.utc


@pytest.mark.parametrize(
    "value",
    [False, None, 1, 0, "true", [], {}],
)
def test_invalid_simulation_mode(observation_factory, value):
    with pytest.raises(EventProvenanceError):
        observation_factory(simulation_mode=value)


@pytest.mark.parametrize(
    "value",
    [
        UUID("00000000-0000-1000-8000-000000000001"),
        UUID(int=0),
        "00000000-0000-4000-8000-000000000001",
        None,
        123,
        True,
    ],
)
def test_invalid_uuid(observation_factory, value):
    with pytest.raises(EventProvenanceError):
        observation_factory(event_id=value)


@pytest.mark.parametrize(
    "value",
    [
        "deleted",
        "directory",
        "cpu_spike",
        "high_entropy",
        "CREATED",
        "",
        None,
        1,
        [],
    ],
)
def test_invalid_event_type(observation_factory, value):
    with pytest.raises(EventProvenanceError):
        observation_factory(event_type=value)


@pytest.mark.parametrize(
    "value",
    [
        datetime(2026, 11, 28),
        None,
        "2026-11-28T08:00:00Z",
        123,
        True,
    ],
)
def test_invalid_timestamp(observation_factory, value):
    with pytest.raises(EventProvenanceError):
        observation_factory(observed_at=value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        None,
        123,
        Path(SOURCE),
        "/data/sandbox/sample.txt",
        "data/sandbox/../outside.txt",
        "data/sandbox/a/../../outside.txt",
        "data/quarantine/sample.txt",
        "data/sandbox_other/sample.txt",
        "data/sandbox",
        "data/sandbox/./sample.txt",
        "data//sandbox/sample.txt",
        "data/sandbox/sample.txt/",
        "./data/sandbox/sample.txt",
        "data/sandbox/a\x00.txt",
        "data/sandbox/a\n.txt",
        "data/sandbox/a\t.txt",
        "data/sandbox/a\x7f.txt",
        "data/sandbox/a\x85.txt",
        "data/sandbox/" + "a" * 4096,
    ],
)
def test_invalid_source_path(observation_factory, value):
    with pytest.raises(EventProvenanceError):
        observation_factory(
            source_relative_path=value,
            observed_relative_path=value,
        )


@pytest.mark.parametrize(
    "path",
    [
        "data/sandbox/nested/file.txt",
        "data/sandbox/file with spaces.txt",
        "data/sandbox/.hidden",
        "data/sandbox/a/b/c/file.txt",
    ],
)
def test_valid_normalized_paths(observation_factory, path):
    record = observation_factory(
        source_relative_path=path,
        observed_relative_path=path,
    )

    assert record.observed_relative_path == path


@pytest.mark.parametrize(
    "event_type",
    ["created", "modified"],
)
def test_unexpected_destination(observation_factory, event_type):
    with pytest.raises(EventProvenanceError):
        observation_factory(
            event_type=event_type,
            destination_relative_path=DESTINATION,
        )


@pytest.mark.parametrize(
    "event_type",
    ["created", "modified"],
)
def test_observed_path_mismatch(observation_factory, event_type):
    with pytest.raises(EventProvenanceError):
        observation_factory(
            event_type=event_type,
            observed_relative_path=DESTINATION,
        )


@pytest.mark.parametrize(
    "destination,observed",
    [
        (None, SOURCE),
        (SOURCE, SOURCE),
        (DESTINATION, SOURCE),
        ("data/quarantine/file.txt", "data/quarantine/file.txt"),
        ("data/sandbox/../outside.txt", SOURCE),
        ("/tmp/file.txt", SOURCE),
    ],
)
def test_invalid_move_binding(
    observation_factory,
    destination,
    observed,
):
    with pytest.raises(EventProvenanceError):
        observation_factory(
            event_type="moved",
            destination_relative_path=destination,
            observed_relative_path=observed,
        )


@pytest.mark.parametrize(
    "value",
    [
        None,
        list(SIGNATURE),
        "invalid",
        {},
        (),
        SIGNATURE[:6],
        SIGNATURE + (0,),
        (True,) + SIGNATURE[1:],
        (1.5,) + SIGNATURE[1:],
    ],
)
def test_invalid_signature_structure(observation_factory, value):
    with pytest.raises(EventProvenanceError):
        observation_factory(source_signature=value)


@pytest.mark.parametrize(
    "index,value",
    [
        (0, -1),
        (1, 0),
        (1, -1),
        (2, -1),
        (2, 0x100000000),
        (2, stat.S_IFDIR | 0o700),
        (2, stat.S_IFLNK | 0o777),
        (2, stat.S_IFIFO | 0o600),
        (2, stat.S_IFSOCK | 0o600),
        (2, stat.S_IFCHR | 0o600),
        (2, stat.S_IFBLK | 0o600),
        (3, 0),
        (3, 2),
        (4, -1),
        (4, ResponseManager.MAX_FILE_BYTES + 1),
    ],
)
def test_invalid_signature_values(
    observation_factory,
    index,
    value,
):
    signature = list(SIGNATURE)
    signature[index] = value

    with pytest.raises(EventProvenanceError):
        observation_factory(
            source_signature=tuple(signature),
        )


@pytest.mark.parametrize(
    "size",
    [0, 1, ResponseManager.MAX_FILE_BYTES],
)
def test_signature_size_boundaries(observation_factory, size):
    signature = list(SIGNATURE)
    signature[4] = size

    record = observation_factory(
        source_signature=tuple(signature),
    )

    assert record.source_signature[4] == size


def test_pre_epoch_signature_timestamps(observation_factory):
    signature = SIGNATURE[:5] + (-1, -1)

    record = observation_factory(
        source_signature=signature,
    )

    assert record.source_signature == signature


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_id", uuid4()),
        ("event_type", "modified"),
        ("observed_at", NOW + timedelta(seconds=1)),
        ("source_relative_path", DESTINATION),
        ("destination_relative_path", DESTINATION),
        ("observed_relative_path", DESTINATION),
        ("source_signature", SIGNATURE[:5] + (-1, -1)),
        ("simulation_mode", False),
    ],
)
def test_immutable_fields(observation_factory, field, value):
    record = observation_factory()

    with pytest.raises(FrozenInstanceError):
        setattr(record, field, value)


def test_slotted_observation(observation_factory):
    record = observation_factory()

    assert not hasattr(record, "__dict__")


def test_hashable_observation(observation_factory):
    record = observation_factory()

    assert type(hash(record)) is int


def test_invalid_replacement_rejected(observation_factory):
    record = observation_factory()

    with pytest.raises(EventProvenanceError):
        replace(record, simulation_mode=False)

    assert record.simulation_mode is True


def test_valid_replacement_revalidated(observation_factory):
    record = observation_factory()

    updated = replace(record, event_type="modified")

    assert updated.event_type == "modified"
    assert record.event_type == "created"
    assert updated.event_id == record.event_id


def test_distinct_observation_identifiers(observation_factory):
    first = observation_factory()
    second = observation_factory()

    assert first.event_id != second.event_id
    assert first != second



@pytest.mark.parametrize(
    "value",
    [
        datetime.min.replace(
            tzinfo=timezone(timedelta(hours=1))
        ),
        datetime.max.replace(
            tzinfo=timezone(timedelta(hours=-1))
        ),
    ],
    ids=["utc-underflow", "utc-overflow"],
)
def test_timestamp_normalization_overflow(
    observation_factory,
    value,
):
    with pytest.raises(
        EventProvenanceError,
        match="Invalid observation timestamp",
    ) as captured:
        observation_factory(observed_at=value)

    assert isinstance(
        captured.value.__cause__,
        OverflowError,
    )


def test_timestamp_normalization_value_error(
    observation_factory,
):
    from datetime import tzinfo

    class FailingTimezone(tzinfo):
        def __init__(self):
            self.calls = 0

        def utcoffset(self, value):
            self.calls += 1

            if self.calls > 1:
                raise ValueError("Injected timezone failure")

            return timedelta(hours=1)

        def dst(self, value):
            return timedelta(0)

    value = NOW.replace(tzinfo=FailingTimezone())

    with pytest.raises(
        EventProvenanceError,
        match="Invalid observation timestamp",
    ) as captured:
        observation_factory(observed_at=value)

    assert isinstance(
        captured.value.__cause__,
        ValueError,
    )


def test_timestamp_missing_utc_offset(
    observation_factory,
):
    from datetime import tzinfo

    class MissingOffsetTimezone(tzinfo):
        def utcoffset(self, value):
            return None

    value = NOW.replace(tzinfo=MissingOffsetTimezone())

    with pytest.raises(
        EventProvenanceError,
        match="Observation timestamp must be timezone-aware",
    ):
        observation_factory(observed_at=value)



@pytest.mark.parametrize(
    "error_type",
    [ValueError, TypeError, OverflowError],
)
def test_initial_timezone_exception_normalized(
    observation_factory,
    error_type,
):
    from datetime import tzinfo

    class InitialFailureTimezone(tzinfo):
        def utcoffset(self, value):
            raise error_type("Controlled initial failure")

    value = NOW.replace(
        tzinfo=InitialFailureTimezone()
    )

    with pytest.raises(
        EventProvenanceError,
        match="Invalid observation timestamp",
    ) as captured:
        observation_factory(observed_at=value)

    assert type(captured.value.__cause__) is error_type


@pytest.mark.parametrize(
    "error_type",
    [TypeError, OverflowError],
)
def test_normalization_additional_exceptions(
    observation_factory,
    error_type,
):
    from datetime import tzinfo

    class NormalizationFailureTimezone(tzinfo):
        def __init__(self):
            self.calls = 0

        def utcoffset(self, value):
            self.calls += 1

            if self.calls > 1:
                raise error_type(
                    "Controlled normalization failure"
                )

            return timedelta(hours=1)

        def dst(self, value):
            return timedelta(0)

    value = NOW.replace(
        tzinfo=NormalizationFailureTimezone()
    )

    with pytest.raises(
        EventProvenanceError,
        match="Invalid observation timestamp",
    ) as captured:
        observation_factory(observed_at=value)

    assert type(captured.value.__cause__) is error_type


@pytest.mark.parametrize(
    "offset,cause_type",
    [
        ("invalid-offset", TypeError),
        (timedelta(hours=24), ValueError),
        (timedelta(hours=-24), ValueError),
    ],
)
def test_invalid_timezone_offset_normalized(
    observation_factory,
    offset,
    cause_type,
):
    from datetime import tzinfo

    class InvalidOffsetTimezone(tzinfo):
        def utcoffset(self, value):
            return offset

    value = NOW.replace(
        tzinfo=InvalidOffsetTimezone()
    )

    with pytest.raises(
        EventProvenanceError,
        match="Invalid observation timestamp",
    ) as captured:
        observation_factory(observed_at=value)

    assert type(captured.value.__cause__) is cause_type


@pytest.mark.parametrize(
    "value",
    [
        datetime.min.replace(tzinfo=timezone.utc),
        datetime.max.replace(tzinfo=timezone.utc),
    ],
)
def test_valid_utc_datetime_boundaries(
    observation_factory,
    value,
):
    record = observation_factory(observed_at=value)

    assert record.observed_at == value
    assert record.observed_at.tzinfo is timezone.utc
    assert record.simulation_mode is True


def test_recovery_after_invalid_timezone(
    observation_factory,
):
    from datetime import tzinfo

    class InvalidTimezone(tzinfo):
        def utcoffset(self, value):
            raise TypeError("Controlled failure")

    with pytest.raises(EventProvenanceError):
        observation_factory(
            observed_at=NOW.replace(
                tzinfo=InvalidTimezone()
            )
        )

    record = observation_factory(observed_at=NOW)

    assert record.observed_at == NOW
    assert record.simulation_mode is True
    assert record.source_signature == SIGNATURE
    assert record.event_id.version == 4
