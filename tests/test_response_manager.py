"""Security regression tests for simulation-only responses."""

import os
import socket

from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.response_manager import (
    ResponseManager,
    ResponseSecurityError,
)


def make_config(
    simulation=True,
    quarantine="data/quarantine",
):
    return SimpleNamespace(
        app=SimpleNamespace(
            simulation_mode=simulation
        ),
        storage=SimpleNamespace(
            quarantine=quarantine
        ),
    )


@pytest.fixture
def environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    sandbox = tmp_path / "data/sandbox"
    quarantine = tmp_path / "data/quarantine"

    sandbox.mkdir(parents=True)
    quarantine.mkdir(mode=0o700)

    nested = sandbox / "nested"
    nested.mkdir()

    regular = sandbox / "regular.txt"
    regular.write_bytes(b"Harmless evidence")

    nested_file = nested / "nested.txt"
    nested_file.write_bytes(b"Nested evidence")

    empty = sandbox / "empty.txt"
    empty.touch()

    external = tmp_path / "external.txt"
    external.write_bytes(b"External dummy file")

    return SimpleNamespace(
        root=tmp_path,
        sandbox=sandbox,
        quarantine=quarantine,
        regular=regular,
        nested=nested,
        nested_file=nested_file,
        empty=empty,
        external=external,
        manager=ResponseManager(make_config()),
    )


@pytest.mark.parametrize(
    "source,expected",
    [
        ("regular", "regular.txt"),
        ("nested_file", "nested/nested.txt"),
        ("empty", "empty.txt"),
    ],
)
def test_valid_absolute_sources(
    environment, source, expected
):
    path = getattr(environment, source)

    result = environment.manager.validate_source(path)

    assert result["relative_path"] == expected
    assert result["size_bytes"] == path.stat().st_size
    assert result["device"] == path.stat().st_dev
    assert result["inode"] == path.stat().st_ino
    assert result["simulation_mode"] is True


@pytest.mark.parametrize(
    "path",
    [
        "data/sandbox/regular.txt",
        "data/sandbox/nested/nested.txt",
        "data/sandbox/empty.txt",
    ],
)
def test_valid_relative_sources(environment, path):
    result = environment.manager.validate_source(path)

    assert result["simulation_mode"] is True
    assert result["relative_path"] == str(
        Path(path).relative_to("data/sandbox")
    )


def test_absolute_string_source(environment):
    result = environment.manager.validate_source(
        str(environment.regular)
    )

    assert result["relative_path"] == "regular.txt"


@pytest.mark.parametrize(
    "path",
    [
        "",
        " ",
        None,
        123,
        [],
        {},
        b"data/sandbox/regular.txt",
        "external.txt",
        "data/sandbox",
        "data/sandbox/../../external.txt",
        "data/sandbox/nested/../regular.txt",
        "data/sandbox_evil/regular.txt",
    ],
)
def test_invalid_paths(environment, path):
    with pytest.raises(ResponseSecurityError):
        environment.manager.validate_source(path)


def test_external_absolute_path(environment):
    with pytest.raises(ResponseSecurityError):
        environment.manager.validate_source(
            environment.external
        )


def test_directory_source(environment):
    with pytest.raises(ResponseSecurityError):
        environment.manager.validate_source(
            environment.nested
        )


def test_missing_source(environment):
    with pytest.raises(FileNotFoundError):
        environment.manager.validate_source(
            environment.sandbox / "missing.txt"
        )


@pytest.mark.parametrize(
    "kind",
    ["external", "internal", "dangling"],
)
def test_file_symlinks(environment, kind):
    targets = {
        "external": environment.external,
        "internal": environment.regular,
        "dangling": environment.root / "missing.txt",
    }

    link = environment.sandbox / "link.txt"
    link.symlink_to(targets[kind])

    with pytest.raises(ResponseSecurityError):
        environment.manager.validate_source(link)


@pytest.mark.parametrize(
    "kind",
    ["external", "internal"],
)
def test_directory_symlinks(environment, kind):
    if kind == "external":
        destination = environment.root
        filename = "external.txt"
    else:
        destination = environment.nested
        filename = "nested.txt"

    link = environment.sandbox / "directory_link"
    link.symlink_to(
        destination,
        target_is_directory=True,
    )

    with pytest.raises(OSError):
        environment.manager.validate_source(
            link / filename
        )


@pytest.mark.parametrize(
    "kind",
    ["external", "internal"],
)
def test_hardlink_rejection(environment, kind):
    source = (
        environment.external
        if kind == "external"
        else environment.regular
    )

    link = environment.sandbox / "hardlink.txt"
    os.link(source, link)

    with pytest.raises(ResponseSecurityError):
        environment.manager.validate_source(link)


def test_fifo_rejection(environment):
    fifo = environment.sandbox / "test_fifo"
    os.mkfifo(fifo)

    with pytest.raises(ResponseSecurityError):
        environment.manager.validate_source(fifo)


def test_socket_rejection(environment):
    path = environment.sandbox / "test_socket"

    with socket.socket(
        socket.AF_UNIX,
        socket.SOCK_STREAM,
    ) as server:
        server.bind(str(path))

        with pytest.raises(ResponseSecurityError):
            environment.manager.validate_source(path)


@pytest.mark.parametrize(
    "kind",
    ["relative", "absolute", "path_object"],
)
def test_null_byte_rejection(environment, kind):
    name = "a" + chr(0) + "b"

    if kind == "relative":
        path = "data/sandbox/" + name
    elif kind == "absolute":
        path = str(environment.sandbox) + "/" + name
    else:
        path = Path("data/sandbox/" + name)

    with pytest.raises(
        ResponseSecurityError,
        match="Invalid source path",
    ):
        environment.manager.validate_source(path)


def test_literal_escape_filename(environment):
    name = "literal_" + chr(92) + "x00.txt"

    path = environment.sandbox / name
    path.write_bytes(b"Valid Linux filename")

    result = environment.manager.validate_source(path)

    assert result["relative_path"] == name


@pytest.mark.parametrize(
    "value",
    [False, None, 0, 1, "true"],
)
def test_simulation_required(environment, value):
    with pytest.raises(ResponseSecurityError):
        ResponseManager(
            make_config(simulation=value)
        )


@pytest.mark.parametrize(
    "destination",
    [
        "/tmp",
        "data/sandbox",
        "data/quarantine/../quarantine",
        "data/other",
    ],
)
def test_invalid_quarantine_configuration(
    environment, destination
):
    with pytest.raises(ResponseSecurityError):
        ResponseManager(
            make_config(quarantine=destination)
        )


def test_absolute_quarantine_configuration(environment):
    manager = ResponseManager(
        make_config(
            quarantine=str(environment.quarantine)
        )
    )

    assert manager.quarantine == environment.quarantine


@pytest.mark.parametrize(
    "directory",
    ["sandbox", "quarantine"],
)
def test_missing_storage_directory(
    environment, directory
):
    path = getattr(environment, directory)

    path.rename(path.with_name(directory + "_old"))

    with pytest.raises(OSError):
        ResponseManager(make_config())


@pytest.mark.parametrize(
    "directory",
    ["sandbox", "quarantine"],
)
def test_storage_directory_symlink(
    environment, directory
):
    path = getattr(environment, directory)
    moved = path.with_name(directory + "_old")

    path.rename(moved)
    path.symlink_to(
        moved,
        target_is_directory=True,
    )

    with pytest.raises(OSError):
        ResponseManager(make_config())


def test_source_identity_change(
    environment, monkeypatch
):
    original_open = os.open

    def replacing_open(path, flags, *args, **kwargs):
        if (
            path == environment.regular.name
            and flags == environment.manager.FILE_FLAGS
        ):
            environment.regular.rename(
                environment.sandbox / "original.txt"
            )

            environment.regular.write_bytes(
                b"Replacement dummy file"
            )

        return original_open(
            path, flags, *args, **kwargs
        )

    monkeypatch.setattr(os, "open", replacing_open)

    with pytest.raises(
        ResponseSecurityError,
        match="Source identity changed",
    ):
        environment.manager.validate_source(
            environment.regular
        )


def test_source_descriptor_cleanup(environment):
    with environment.manager._open_source(
        environment.regular
    ) as (fd, info):
        assert os.fstat(fd).st_ino == info.st_ino

    with pytest.raises(OSError):
        os.fstat(fd)


def test_descriptor_cleanup_on_exception(environment):
    with pytest.raises(RuntimeError):
        with environment.manager._open_source(
            environment.regular
        ) as (fd, _):
            raise RuntimeError("Injected test error")

    with pytest.raises(OSError):
        os.fstat(fd)


def test_source_content_preserved(environment):
    before = environment.regular.read_bytes()

    for _ in range(10):
        environment.manager.validate_source(
            environment.regular
        )

    assert environment.regular.read_bytes() == before
    assert not list(environment.quarantine.iterdir())


def test_open_directory_rejects_relative_path(
    environment, monkeypatch
):
    """Reject relative directories before opening descriptors."""

    def forbidden_open(*args, **kwargs):
        pytest.fail("Filesystem open must not be called")

    monkeypatch.setattr(os, "open", forbidden_open)

    with pytest.raises(
        ResponseSecurityError,
        match="Absolute directory required",
    ):
        with environment.manager._open_directory(
            Path("data/sandbox")
        ):
            pytest.fail("Relative directory accepted")


def test_open_directory_rejects_traversal(
    environment, monkeypatch
):
    """Reject traversal before opening descriptors."""

    unsafe_directory = (
        environment.sandbox / ".." / "quarantine"
    )

    assert unsafe_directory.is_absolute()
    assert ".." in unsafe_directory.parts

    def forbidden_open(*args, **kwargs):
        pytest.fail("Filesystem open must not be called")

    monkeypatch.setattr(os, "open", forbidden_open)

    with pytest.raises(
        ResponseSecurityError,
        match="Directory traversal rejected",
    ):
        with environment.manager._open_directory(
            unsafe_directory
        ):
            pytest.fail("Traversal directory accepted")
