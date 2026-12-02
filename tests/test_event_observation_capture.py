"""Permanent tests for secure simulation-only observation capture."""

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
import os
import socket

import pytest

from app.core.config import load_config
from app.core.event_provenance import (
    EventObservation,
    EventProvenanceError,
)
from app.core.event_observation_capture import (
    EventObservationCapture,
)
from app.core.response_manager import (
    ResponseManager,
    ResponseSecurityError,
)


@pytest.fixture
def environment(tmp_path, monkeypatch):
    config = load_config(
        Path(__file__).resolve().parents[1] / "config.yaml"
    )

    monkeypatch.chdir(tmp_path)

    sandbox = tmp_path / "data/sandbox"
    quarantine = tmp_path / "data/quarantine"

    sandbox.mkdir(parents=True, mode=0o700)
    quarantine.mkdir(mode=0o700)

    sample = sandbox / "sample.txt"
    sample.write_bytes(b"Synthetic observation content")
    sample.chmod(0o600)

    capture = EventObservationCapture(config)

    yield config, capture, sample, quarantine

    assert not list(quarantine.iterdir())
    assert not (tmp_path / "data/evidence_metadata").exists()
    assert not (tmp_path / "data/rdrs.db").exists()


def signature(path):
    info = path.stat()

    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@pytest.mark.parametrize("kind", ["created", "modified"])
@pytest.mark.parametrize("absolute", [False, True])
def test_valid_source_capture(environment, kind, absolute):
    _, capture, sample, _ = environment

    path = (
        str(sample)
        if absolute
        else "data/sandbox/sample.txt"
    )

    original = signature(sample)
    contents = sample.read_bytes()
    before = datetime.now(timezone.utc)

    record = capture.capture(kind, path)

    after = datetime.now(timezone.utc)

    assert type(record) is EventObservation
    assert record.event_type == kind
    assert record.source_relative_path == "data/sandbox/sample.txt"
    assert record.observed_relative_path == record.source_relative_path
    assert record.destination_relative_path is None
    assert record.source_signature == original
    assert record.simulation_mode is True
    assert record.event_id.version == 4
    assert record.observed_at.tzinfo is timezone.utc
    assert before <= record.observed_at <= after
    assert sample.read_bytes() == contents
    assert signature(sample) == original


def test_moved_destination_capture(environment):
    _, capture, sample, _ = environment

    previous = capture.capture("created", str(sample))

    destination = sample.with_name("renamed.txt")
    sample.rename(destination)

    record = capture.capture(
        "moved",
        str(sample),
        destination_path=str(destination),
    )

    assert record.event_type == "moved"
    assert record.source_relative_path == "data/sandbox/sample.txt"
    assert record.destination_relative_path == "data/sandbox/renamed.txt"
    assert record.observed_relative_path == record.destination_relative_path
    assert record.source_signature == signature(destination)
    assert record.source_signature[1] == previous.source_signature[1]
    assert record.event_id != previous.event_id
    assert not sample.exists()


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        None,
        123,
        True,
        b"data/sandbox/sample.txt",
        Path("data/sandbox/sample.txt"),
        [],
        {},
        "data/sandbox",
        "data/sandbox/../outside.txt",
        "data/sandbox/a/../../outside.txt",
        "../data/sandbox/sample.txt",
        "./data/sandbox/sample.txt",
        "data/sandbox/./sample.txt",
        "data//sandbox/sample.txt",
        "data/sandbox/sample.txt/",
        "data/quarantine/sample.txt",
        "data/sandbox_other/sample.txt",
        "/tmp/outside.txt",
        "data/sandbox/a" + chr(0),
        "data/sandbox/a" + chr(9),
        "data/sandbox/a" + chr(10),
        "data/sandbox/a" + chr(13),
        "data/sandbox/a" + chr(127),
        "data/sandbox/a" + chr(133),
        "data/sandbox/" + "a" * 4097,
    ],
)
def test_invalid_raw_paths(environment, value):
    _, capture, _, _ = environment

    with pytest.raises(EventProvenanceError):
        capture.capture("created", value)


@pytest.mark.parametrize(
    "suffix",
    [
        "//sample.txt",
        "/./sample.txt",
        "/../sandbox/sample.txt",
        "",
    ],
)
def test_invalid_absolute_paths(environment, suffix):
    _, capture, sample, _ = environment

    with pytest.raises(EventProvenanceError):
        capture.capture(
            "created",
            str(sample.parent) + suffix,
        )


def test_double_leading_slash(environment):
    _, capture, sample, _ = environment

    with pytest.raises(EventProvenanceError):
        capture.capture("created", "/" + str(sample))


@pytest.mark.parametrize(
    "kind",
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
def test_unsupported_event_types(environment, kind):
    _, capture, sample, _ = environment

    with pytest.raises(EventProvenanceError):
        capture.capture(kind, str(sample))


@pytest.mark.parametrize("kind", ["created", "modified"])
def test_unexpected_destination(environment, kind):
    _, capture, sample, _ = environment

    with pytest.raises(EventProvenanceError):
        capture.capture(
            kind,
            str(sample),
            destination_path=str(sample),
        )


@pytest.mark.parametrize(
    "destination",
    [
        None,
        "data/sandbox/sample.txt",
        "data/sandbox/missing.txt",
        "data/quarantine/sample.txt",
        "data//sandbox/sample.txt",
        "data/sandbox/../outside.txt",
    ],
)
def test_invalid_move_destination(environment, destination):
    _, capture, sample, _ = environment

    with pytest.raises(EventProvenanceError):
        capture.capture(
            "moved",
            str(sample),
            destination_path=destination,
        )


def test_invalid_move_source(environment):
    _, capture, sample, _ = environment

    with pytest.raises(EventProvenanceError):
        capture.capture(
            "moved",
            "data/quarantine/previous.txt",
            destination_path=str(sample),
        )


@pytest.mark.parametrize(
    "kind",
    [
        "internal",
        "external",
        "dangling",
        "loop",
        "parent",
    ],
)
def test_symlink_rejection(environment, kind):
    _, capture, sample, _ = environment

    sandbox = sample.parent
    outside = capture._root / "outside"
    outside.mkdir()

    external = outside / "external.txt"
    external.write_bytes(b"External synthetic file")

    link = sandbox / "link"

    if kind == "internal":
        link.symlink_to(sample)
        candidate = link

    elif kind == "external":
        link.symlink_to(external)
        candidate = link

    elif kind == "dangling":
        link.symlink_to(sandbox / "missing.txt")
        candidate = link

    elif kind == "loop":
        link.symlink_to(link)
        candidate = link

    else:
        link.symlink_to(outside, target_is_directory=True)
        candidate = link / "external.txt"

    with pytest.raises(EventProvenanceError):
        capture.capture("created", str(candidate))

    assert link.is_symlink()
    assert external.read_bytes() == b"External synthetic file"


@pytest.mark.parametrize("alias", [False, True])
def test_hardlink_rejection(environment, alias):
    _, capture, sample, _ = environment

    link = sample.with_name("hardlink.txt")
    os.link(sample, link)

    candidate = link if alias else sample

    with pytest.raises(EventProvenanceError):
        capture.capture("created", str(candidate))

    assert sample.stat().st_nlink == 2


@pytest.mark.parametrize("kind", ["missing", "directory", "fifo"])
def test_unsafe_file_types(environment, kind):
    _, capture, sample, _ = environment

    candidate = sample.with_name("unsafe")

    if kind == "directory":
        candidate.mkdir()

    elif kind == "fifo":
        os.mkfifo(candidate, mode=0o600)

    with pytest.raises(EventProvenanceError):
        capture.capture("created", str(candidate))


def test_unix_socket_rejection(environment):
    _, capture, sample, _ = environment

    candidate = sample.with_name("socket")

    with socket.socket(
        socket.AF_UNIX,
        socket.SOCK_STREAM,
    ) as local_socket:
        local_socket.bind(str(candidate))

        with pytest.raises(EventProvenanceError):
            capture.capture("created", str(candidate))


@pytest.mark.parametrize(
    "size",
    [0, 1, ResponseManager.MAX_FILE_BYTES],
)
def test_valid_file_size_boundaries(environment, size):
    _, capture, sample, _ = environment

    with sample.open("wb") as handle:
        handle.truncate(size)

    record = capture.capture("created", str(sample))

    assert record.source_signature[4] == size


def test_oversized_file_rejected(environment):
    _, capture, sample, _ = environment

    with sample.open("wb") as handle:
        handle.truncate(ResponseManager.MAX_FILE_BYTES + 1)

    with pytest.raises(EventProvenanceError):
        capture.capture("created", str(sample))


def test_nested_file_capture(environment):
    _, capture, sample, _ = environment

    nested = sample.parent / "nested"
    nested.mkdir()

    candidate = nested / "file with spaces.txt"
    candidate.write_bytes(b"Nested synthetic content")

    record = capture.capture("created", str(candidate))

    assert record.observed_relative_path == (
        "data/sandbox/nested/file with spaces.txt"
    )

    assert record.source_signature == signature(candidate)


@pytest.mark.parametrize(
    "section,attribute,value",
    [
        ("app", "simulation_mode", False),
        ("monitoring", "directories", ["data/sandbox", "outside"]),
        ("storage", "quarantine", "outside"),
    ],
)
@pytest.mark.parametrize("constructor", [False, True])
def test_configuration_rejection(
    environment,
    section,
    attribute,
    value,
    constructor,
    monkeypatch,
):
    config, capture, sample, _ = environment

    monkeypatch.setattr(
        getattr(config, section),
        attribute,
        value,
    )

    with pytest.raises(EventProvenanceError):
        if constructor:
            EventObservationCapture(config)
        else:
            capture.capture("created", str(sample))


@pytest.mark.parametrize(
    "attribute",
    ["root", "sandbox", "quarantine"],
)
def test_changed_manager_scope(
    environment,
    attribute,
    monkeypatch,
):
    _, capture, sample, _ = environment

    monkeypatch.setattr(
        capture._manager,
        attribute,
        capture._root / "outside",
    )

    with pytest.raises(EventProvenanceError):
        capture.capture("created", str(sample))


@pytest.mark.parametrize(
    "error_type",
    [OSError, ResponseSecurityError],
)
def test_constructor_failure_normalization(
    environment,
    error_type,
):
    config, _, _, _ = environment

    error = error_type("Synthetic initialization failure")

    with patch(
        "app.core.event_observation_capture.ResponseManager",
        side_effect=error,
    ):
        with pytest.raises(EventProvenanceError) as caught:
            EventObservationCapture(config)

    assert caught.value.__cause__ is error


@pytest.mark.parametrize(
    "error_type",
    [OSError, ResponseSecurityError],
)
def test_capture_failure_normalization(
    environment,
    error_type,
):
    _, capture, sample, _ = environment

    error = error_type("Synthetic capture failure")

    with patch.object(
        capture._manager,
        "validate_source",
        side_effect=error,
    ):
        with pytest.raises(EventProvenanceError) as caught:
            capture.capture("created", str(sample))

    assert caught.value.__cause__ is error


@pytest.mark.parametrize("value", [None, [], "invalid", {}])
def test_invalid_metadata_container(environment, value):
    _, capture, sample, _ = environment

    with patch.object(
        capture._manager,
        "validate_source",
        return_value=value,
    ):
        with pytest.raises(EventProvenanceError):
            capture.capture("created", str(sample))


@pytest.mark.parametrize(
    "field,value",
    [
        ("simulation_mode", False),
        ("simulation_mode", 1),
        ("relative_path", "other.txt"),
        ("relative_path", "/tmp/sample.txt"),
        ("relative_path", None),
        ("source_signature", None),
        ("source_signature", []),
        ("source_signature", (1, 2, 3)),
        ("device", True),
        ("inode", "invalid"),
        ("size_bytes", 1.5),
    ],
)
def test_invalid_metadata_values(environment, field, value):
    _, capture, sample, _ = environment

    metadata = capture._manager.validate_source(
        str(sample),
        include_signature=True,
    )

    metadata[field] = value

    with patch.object(
        capture._manager,
        "validate_source",
        return_value=metadata,
    ):
        with pytest.raises(EventProvenanceError):
            capture.capture("created", str(sample))


@pytest.mark.parametrize(
    "field",
    ["device", "inode", "size_bytes"],
)
def test_metadata_identity_mismatch(environment, field):
    _, capture, sample, _ = environment

    metadata = capture._manager.validate_source(
        str(sample),
        include_signature=True,
    )

    metadata[field] += 1

    with patch.object(
        capture._manager,
        "validate_source",
        return_value=metadata,
    ):
        with pytest.raises(EventProvenanceError):
            capture.capture("created", str(sample))


@pytest.mark.parametrize(
    "field",
    [
        "relative_path",
        "source_signature",
        "simulation_mode",
        "device",
        "inode",
        "size_bytes",
    ],
)
def test_missing_metadata_fields(environment, field):
    _, capture, sample, _ = environment

    metadata = capture._manager.validate_source(
        str(sample),
        include_signature=True,
    )

    metadata.pop(field)

    with patch.object(
        capture._manager,
        "validate_source",
        return_value=metadata,
    ):
        with pytest.raises(EventProvenanceError):
            capture.capture("created", str(sample))


def test_configuration_change_during_capture(environment):
    config, capture, sample, _ = environment

    real_validate = capture._manager.validate_source

    def disable_simulation(*args, **kwargs):
        result = real_validate(*args, **kwargs)
        config.app.simulation_mode = False
        return result

    try:
        with patch.object(
            capture._manager,
            "validate_source",
            side_effect=disable_simulation,
        ):
            with pytest.raises(EventProvenanceError):
                capture.capture("created", str(sample))
    finally:
        config.app.simulation_mode = True


@pytest.mark.parametrize("deduplicate", [False, True])
def test_replacement_stale_signature_rejection(
    environment,
    deduplicate,
):
    _, capture, sample, quarantine = environment

    previous = capture.capture("created", str(sample))

    replacement = sample.with_name("replacement.txt")
    replacement.write_bytes(b"Synthetic replacement content")
    replacement.replace(sample)

    current = capture.capture("modified", str(sample))

    assert current.source_signature != previous.source_signature
    assert current.source_signature[1] != previous.source_signature[1]
    assert current.event_id != previous.event_id

    with pytest.raises(ResponseSecurityError):
        capture._manager.preserve_evidence(
            str(sample),
            deduplicate=deduplicate,
            expected_signature=previous.source_signature,
        )

    assert not list(quarantine.iterdir())
    assert sample.read_bytes() == b"Synthetic replacement content"


def test_same_inode_content_change(environment):
    _, capture, sample, _ = environment

    previous = capture.capture("created", str(sample))
    size = sample.stat().st_size

    sample.write_bytes(b"X" * size)

    info = sample.stat()

    os.utime(
        sample,
        ns=(
            info.st_atime_ns,
            previous.source_signature[5] + 1000000000,
        ),
    )

    current = capture.capture("modified", str(sample))

    assert current.source_signature[1] == previous.source_signature[1]
    assert current.source_signature[4] == previous.source_signature[4]
    assert current.source_signature != previous.source_signature

    with pytest.raises(ResponseSecurityError):
        capture._manager.preserve_evidence(
            str(sample),
            expected_signature=previous.source_signature,
        )


def test_consistent_mocked_metadata_trust_limitation(environment):
    _, capture, sample, _ = environment

    real = capture.capture("created", str(sample))

    metadata = capture._manager.validate_source(
        str(sample),
        include_signature=True,
    )

    forged = list(metadata["source_signature"])
    forged[1] += 1

    metadata["inode"] = forged[1]
    metadata["source_signature"] = tuple(forged)

    with patch.object(
        capture._manager,
        "validate_source",
        return_value=metadata,
    ):
        record = capture.capture("created", str(sample))

    assert record.source_signature == tuple(forged)
    assert record.source_signature != real.source_signature


def test_recovery_after_rejected_capture(environment):
    _, capture, sample, _ = environment

    with pytest.raises(EventProvenanceError):
        capture.capture("deleted", str(sample))

    first = capture.capture("created", str(sample))
    second = capture.capture("modified", str(sample))

    assert first.event_id != second.event_id
    assert first.source_signature == second.source_signature
    assert second.source_signature == signature(sample)
    assert second.simulation_mode is True
