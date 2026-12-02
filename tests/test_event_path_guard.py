"""Filesystem telemetry sandbox security tests."""

from pathlib import Path

import pytest

from app.core.event_path_guard import (
    EventPathError,
    validate_event_path,
    validate_event_paths,
)


@pytest.fixture
def sandbox(tmp_path):
    root = tmp_path / "sandbox"
    root.mkdir()
    return root


def test_existing_file(sandbox):
    path = sandbox / "sample.txt"
    path.write_text("Safe test data")

    assert validate_event_path(path, sandbox) == str(path)


def test_nested_file(sandbox):
    folder = sandbox / "nested"
    folder.mkdir()
    path = folder / "sample.txt"
    path.touch()

    assert validate_event_path(path, sandbox) == str(path)


def test_deleted_file(sandbox):
    path = sandbox / "deleted.txt"
    path.touch()
    path.unlink()

    assert validate_event_path(path, sandbox) == str(path)


def test_relative_path(sandbox, monkeypatch):
    monkeypatch.chdir(sandbox.parent)

    assert validate_event_path(
        "sandbox/sample.txt", sandbox
    ) == str(sandbox / "sample.txt")


def test_outside_sandbox(sandbox):
    with pytest.raises(EventPathError):
        validate_event_path(
            sandbox.parent / "outside.txt", sandbox
        )


def test_similar_directory_name(sandbox):
    with pytest.raises(EventPathError):
        validate_event_path(
            sandbox.parent / "sandbox-other" / "test.txt",
            sandbox,
        )


def test_traversal(sandbox):
    with pytest.raises(EventPathError):
        validate_event_path(
            sandbox / ".." / "outside.txt", sandbox
        )


def test_internal_traversal(sandbox):
    with pytest.raises(EventPathError):
        validate_event_path(
            sandbox / "nested" / ".." / "test.txt",
            sandbox,
        )


def test_external_file_symlink(sandbox):
    target = sandbox.parent / "outside.txt"
    target.touch()

    link = sandbox / "link.txt"
    link.symlink_to(target)

    with pytest.raises(EventPathError):
        validate_event_path(link, sandbox)


def test_internal_file_symlink(sandbox):
    target = sandbox / "target.txt"
    target.touch()

    link = sandbox / "link.txt"
    link.symlink_to(target)

    with pytest.raises(EventPathError):
        validate_event_path(link, sandbox)


def test_directory_symlink(sandbox):
    target = sandbox.parent / "external"
    target.mkdir()

    link = sandbox / "linked"
    link.symlink_to(target, target_is_directory=True)

    with pytest.raises(EventPathError):
        validate_event_path(link / "test.txt", sandbox)


def test_dangling_symlink(sandbox):
    link = sandbox / "broken.txt"
    link.symlink_to(sandbox / "missing.txt")

    with pytest.raises(EventPathError):
        validate_event_path(link, sandbox)


def test_sandbox_root_rejected(sandbox):
    with pytest.raises(EventPathError):
        validate_event_path(sandbox, sandbox)


def test_directory_rejected(sandbox):
    folder = sandbox / "folder"
    folder.mkdir()

    with pytest.raises(EventPathError):
        validate_event_path(folder, sandbox)


def test_missing_sandbox_root(sandbox):
    with pytest.raises(EventPathError):
        validate_event_path(
            sandbox / "test.txt",
            sandbox / "missing",
        )


def test_invalid_sandbox_root(sandbox):
    path = sandbox / "root.txt"
    path.touch()

    with pytest.raises(EventPathError):
        validate_event_path(path, path)


@pytest.mark.parametrize("value", [
    None, "", True, 123, [], "bad\\x00path",
])
def test_invalid_path(sandbox, value):
    with pytest.raises(EventPathError):
        validate_event_path(value, sandbox)


@pytest.mark.parametrize("event_type", [
    "created", "modified", "deleted",
])
def test_single_path_events(sandbox, event_type):
    path = sandbox / "sample.txt"

    assert validate_event_paths(
        event_type, path, sandbox
    ) == (str(path), None)


def test_valid_rename(sandbox):
    source = sandbox / "sample.txt"
    destination = sandbox / "sample.locked"
    destination.touch()

    assert validate_event_paths(
        "moved",
        source,
        sandbox,
        destination_path=destination,
    ) == (str(source), str(destination))


def test_rename_outside_sandbox(sandbox):
    with pytest.raises(EventPathError):
        validate_event_paths(
            "moved",
            sandbox / "sample.txt",
            sandbox,
            destination_path=(
                sandbox.parent / "outside.locked"
            ),
        )


def test_rename_missing_destination(sandbox):
    with pytest.raises(EventPathError):
        validate_event_paths(
            "moved", sandbox / "sample.txt", sandbox
        )


def test_unexpected_destination(sandbox):
    with pytest.raises(EventPathError):
        validate_event_paths(
            "created",
            sandbox / "sample.txt",
            sandbox,
            destination_path=sandbox / "other.txt",
        )


def test_unsupported_event(sandbox):
    with pytest.raises(EventPathError):
        validate_event_paths(
            "opened", sandbox / "sample.txt", sandbox
        )


def test_resolved_boundary_recheck(sandbox, monkeypatch):
    candidate = sandbox / "sample.txt"
    original_resolve = Path.resolve

    def simulated_resolution(self, *args, **kwargs):
        if self == candidate:
            return sandbox.parent / "outside.txt"

        return original_resolve(self, *args, **kwargs)

    monkeypatch.setattr(
        Path, "resolve", simulated_resolution
    )

    with pytest.raises(
        EventPathError,
        match="Resolved path outside sandbox",
    ):
        validate_event_path(candidate, sandbox)
