"""Persistent identity validator tests."""

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.persistent_execution_identity import (
    PersistentExecutionIdentity as Guard,
    PersistentIdentityError,
)


@pytest.fixture
def manifest():
    return {
        "version": 1,
        "root": "/opt/rdrs",
        "uid": 1000,
        "directories": {
            name: [2049, index + 100]
            for index, name in enumerate(
                Guard.DIRECTORIES
            )
        },
    }


def encode(manifest):
    return json.dumps(manifest).encode("utf-8")


def identities(manifest):
    return tuple(
        tuple(manifest["directories"][name])
        for name in Guard.DIRECTORIES
    )


def test_valid_manifest(manifest):
    assert Guard._parse(
        encode(manifest)
    ) == manifest


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"{",
        b"\xff",
        b"[]",
        b"null",
        b'{"version":1,"version":1}',
        b"x" * 8193,
    ],
)
def test_invalid_payload(payload):
    with pytest.raises(PersistentIdentityError):
        Guard._parse(payload)


@pytest.mark.parametrize(
    "field,value",
    [
        ("version", True),
        ("version", 2),
        ("uid", True),
        ("uid", 0),
        ("uid", -1),
        ("root", "relative"),
        ("root", "/"),
        ("root", "/opt/../rdrs"),
        ("root", "/opt//rdrs"),
        ("root", "//opt/rdrs"),
        ("root", "/opt/rdrs/"),
        ("root", "/opt/\x00rdrs"),
        ("directories", []),
        ("directories", {}),
    ],
)
def test_invalid_schema(manifest, field, value):
    manifest[field] = value

    with pytest.raises(PersistentIdentityError):
        Guard._parse(encode(manifest))


@pytest.mark.parametrize(
    "identity",
    [
        [True, 1],
        [1, False],
        [-1, 2],
        [1, 0],
        [1],
        [1, 2, 3],
        [2**64, 1],
        ["1", 2],
        None,
    ],
)
def test_invalid_identity(manifest, identity):
    manifest["directories"]["data"] = identity

    with pytest.raises(PersistentIdentityError):
        Guard._parse(encode(manifest))


def test_unknown_field(manifest):
    manifest["unexpected"] = True

    with pytest.raises(PersistentIdentityError):
        Guard._parse(encode(manifest))


@pytest.mark.parametrize(
    "directory,mode,uid,links,valid",
    [
        (True, stat.S_IFDIR | 0o755, 0, 2, True),
        (False, stat.S_IFREG | 0o444, 0, 1, True),
        (True, stat.S_IFDIR | 0o775, 0, 2, False),
        (False, stat.S_IFREG | 0o664, 0, 1, False),
        (False, stat.S_IFREG | 0o444, 1000, 1, False),
        (False, stat.S_IFREG | 0o444, 0, 2, False),
        (False, stat.S_IFLNK | 0o777, 0, 1, False),
        (False, stat.S_IFIFO | 0o444, 0, 1, False),
        (True, stat.S_IFREG | 0o444, 0, 1, False),
    ],
)
def test_trust_metadata(
    directory, mode, uid, links, valid
):
    info = SimpleNamespace(
        st_mode=mode,
        st_uid=uid,
        st_nlink=links,
    )

    if valid:
        Guard._validate_metadata(
            info, directory
        )
    else:
        with pytest.raises(PersistentIdentityError):
            Guard._validate_metadata(
                info, directory
            )


def test_matching_environment(manifest, monkeypatch):
    monkeypatch.setattr(
        os, "geteuid", lambda: 1000
    )
    monkeypatch.setattr(
        Guard,
        "_read_manifest",
        lambda: encode(manifest),
    )

    assert Guard.validate(
        Path(manifest["root"]),
        identities(manifest),
    ) is True


@pytest.mark.parametrize(
    "change",
    ["root", "uid", "identity", "privileged"],
)
def test_environment_mismatch(
    manifest, monkeypatch, change
):
    uid = 1000
    root = Path(manifest["root"])
    current = identities(manifest)

    if change == "root":
        root = Path("/different/rdrs")
    elif change == "uid":
        uid = 1001
    elif change == "privileged":
        uid = 0
    else:
        current = (
            (999, 999),
        ) + current[1:]

    monkeypatch.setattr(
        os, "geteuid", lambda: uid
    )
    monkeypatch.setattr(
        Guard,
        "_read_manifest",
        lambda: encode(manifest),
    )

    with pytest.raises(PersistentIdentityError):
        Guard.validate(root, current)


@pytest.fixture
def filesystem_anchor(
    tmp_path, monkeypatch, manifest
):
    anchor = tmp_path / "trusted"
    anchor.mkdir(mode=0o700)

    path = anchor / "execution-identity.json"
    payload = encode(manifest)

    path.write_bytes(payload)
    path.chmod(0o444)

    monkeypatch.setattr(
        Guard, "MANIFEST", path
    )

    original_fstat = os.fstat

    def simulated_trusted_metadata(fd):
        info = original_fstat(fd)

        return SimpleNamespace(
            st_dev=info.st_dev,
            st_ino=info.st_ino,
            st_uid=0,
            st_mode=(
                info.st_mode & ~0o022
                if stat.S_ISDIR(info.st_mode)
                else info.st_mode
            ),
            st_nlink=info.st_nlink,
            st_size=info.st_size,
            st_mtime_ns=info.st_mtime_ns,
            st_ctime_ns=info.st_ctime_ns,
        )

    monkeypatch.setattr(
        os, "fstat",
        simulated_trusted_metadata,
    )

    return path, payload


def test_read_valid_filesystem_manifest(
    filesystem_anchor
):
    path, payload = filesystem_anchor

    assert Guard._read_manifest() == payload


def test_missing_filesystem_manifest(
    filesystem_anchor
):
    path, payload = filesystem_anchor
    path.unlink()

    with pytest.raises(
        PersistentIdentityError,
        match="Trust anchor unavailable",
    ):
        Guard._read_manifest()


def test_manifest_symlink_rejected(
    filesystem_anchor
):
    path, payload = filesystem_anchor

    target = path.with_name("target.json")
    path.rename(target)
    path.symlink_to(target)

    with pytest.raises(
        PersistentIdentityError,
        match="Trust anchor unavailable",
    ):
        Guard._read_manifest()


def test_manifest_parent_symlink_rejected(
    filesystem_anchor, monkeypatch
):
    path, payload = filesystem_anchor

    alias = path.parent.with_name(
        "trusted-alias"
    )

    alias.symlink_to(
        path.parent,
        target_is_directory=True,
    )

    monkeypatch.setattr(
        Guard,
        "MANIFEST",
        alias / path.name,
    )

    with pytest.raises(
        PersistentIdentityError,
        match="Trust anchor unavailable",
    ):
        Guard._read_manifest()


def test_manifest_hardlink_rejected(
    filesystem_anchor
):
    path, payload = filesystem_anchor

    os.link(
        path,
        path.with_name("second-link.json"),
    )

    with pytest.raises(
        PersistentIdentityError,
        match="Unsafe trust anchor metadata",
    ):
        Guard._read_manifest()


def test_writable_manifest_rejected(
    filesystem_anchor
):
    path, payload = filesystem_anchor
    path.chmod(0o666)

    with pytest.raises(
        PersistentIdentityError,
        match="Unsafe trust anchor metadata",
    ):
        Guard._read_manifest()


def test_untrusted_manifest_owner_rejected(
    filesystem_anchor, monkeypatch
):
    path, payload = filesystem_anchor
    original_fstat = os.fstat

    def untrusted_owner(fd):
        info = original_fstat(fd)

        if stat.S_ISREG(info.st_mode):
            info.st_uid = 1000

        return info

    monkeypatch.setattr(
        os, "fstat", untrusted_owner
    )

    with pytest.raises(
        PersistentIdentityError,
        match="Unsafe trust anchor metadata",
    ):
        Guard._read_manifest()


def test_unsafe_parent_metadata_rejected(
    filesystem_anchor, monkeypatch
):
    path, payload = filesystem_anchor
    original_fstat = os.fstat
    parent_inode = path.parent.stat().st_ino

    def unsafe_parent(fd):
        info = original_fstat(fd)

        if (
            stat.S_ISDIR(info.st_mode)
            and info.st_ino == parent_inode
        ):
            info.st_mode |= 0o020

        return info

    monkeypatch.setattr(
        os, "fstat", unsafe_parent
    )

    with pytest.raises(
        PersistentIdentityError,
        match="Unsafe trust anchor metadata",
    ):
        Guard._read_manifest()


@pytest.mark.parametrize(
    "size", [0, 8193]
)
def test_filesystem_manifest_size_rejected(
    filesystem_anchor, size
):
    path, payload = filesystem_anchor

    path.chmod(0o600)
    path.write_bytes(b"x" * size)
    path.chmod(0o444)

    with pytest.raises(
        PersistentIdentityError,
        match="Invalid manifest size",
    ):
        Guard._read_manifest()


def test_manifest_fifo_rejected(
    filesystem_anchor
):
    path, payload = filesystem_anchor

    path.unlink()
    os.mkfifo(path, 0o400)

    with pytest.raises(
        PersistentIdentityError,
        match="Unsafe trust anchor metadata",
    ):
        Guard._read_manifest()


def test_manifest_directory_rejected(
    filesystem_anchor
):
    path, payload = filesystem_anchor

    path.unlink()
    path.mkdir(mode=0o700)

    with pytest.raises(
        PersistentIdentityError,
        match="Unsafe trust anchor metadata",
    ):
        Guard._read_manifest()


def test_manifest_changes_during_read(
    filesystem_anchor, monkeypatch
):
    path, payload = filesystem_anchor
    original_read = os.read
    changed = False

    def changing_read(fd, count):
        nonlocal changed

        chunk = original_read(fd, count)

        if not changed:
            changed = True

            path.chmod(0o600)

            with path.open("ab") as handle:
                handle.write(b" ")

            path.chmod(0o444)

        return chunk

    monkeypatch.setattr(
        os, "read", changing_read
    )

    with pytest.raises(
        PersistentIdentityError,
        match="Manifest changed during read",
    ):
        Guard._read_manifest()

    assert changed is True


def test_manifest_incomplete_read(
    filesystem_anchor, monkeypatch
):
    monkeypatch.setattr(
        os, "read",
        lambda fd, count: b"",
    )

    with pytest.raises(
        PersistentIdentityError,
        match="Manifest changed during read",
    ):
        Guard._read_manifest()


def test_manifest_read_error(
    filesystem_anchor, monkeypatch
):
    def reject_read(fd, count):
        raise OSError(
            "Synthetic manifest read failure"
        )

    monkeypatch.setattr(
        os, "read", reject_read
    )

    with pytest.raises(
        PersistentIdentityError,
        match="Trust anchor unavailable",
    ):
        Guard._read_manifest()


@pytest.fixture
def restart_environment(tmp_path, monkeypatch):
    from app.core.config import load_config
    from app.core.execution_safety import (
        ExecutionSafety,
    )

    config = load_config()

    root = tmp_path / "project"
    root.mkdir(mode=0o700)

    for name in (
        "data",
        "data/sandbox",
        "data/quarantine",
    ):
        (root / name).mkdir(mode=0o700)

    monkeypatch.chdir(root)

    safety = ExecutionSafety(config)

    baseline = {
        "version": 1,
        "root": str(root.resolve()),
        "uid": os.geteuid(),
        "directories": {
            name: list(identity)
            for name, identity in zip(
                Guard.DIRECTORIES,
                safety._directory_identities,
                strict=True,
            )
        },
    }

    payload = encode(baseline)

    monkeypatch.setattr(
        Guard,
        "_read_manifest",
        lambda: payload,
    )

    return config, root, safety


def test_persistent_identity_unchanged_restart(
    restart_environment
):
    from app.core.execution_safety import (
        ExecutionSafety,
    )

    config, root, original = restart_environment

    restarted = ExecutionSafety(config)

    assert Guard.validate(
        restarted._root,
        restarted._directory_identities,
    ) is True

    assert (
        restarted._directory_identities
        == original._directory_identities
    )


@pytest.mark.parametrize(
    "directory",
    [
        "data",
        "data/sandbox",
        "data/quarantine",
    ],
)
def test_persistent_identity_replacement_restart(
    restart_environment, directory
):
    from app.core.execution_safety import (
        ExecutionSafety,
    )

    config, root, original = restart_environment

    target = root / directory

    previous = target.with_name(
        target.name + ".original"
    )

    target.rename(previous)
    target.mkdir(mode=0o700)

    if directory == "data":
        (target / "sandbox").mkdir(mode=0o700)
        (target / "quarantine").mkdir(mode=0o700)

    restarted = ExecutionSafety(config)

    with pytest.raises(
        PersistentIdentityError,
        match="Persistent directory identity mismatch",
    ):
        Guard.validate(
            restarted._root,
            restarted._directory_identities,
        )


def test_persistent_identity_project_root_replacement(
    restart_environment, monkeypatch
):
    from app.core.execution_safety import (
        ExecutionSafety,
    )

    config, root, original = restart_environment

    monkeypatch.chdir(root.parent)

    previous = root.with_name(
        "project.original"
    )

    root.rename(previous)
    root.mkdir(mode=0o700)

    for name in (
        "data",
        "data/sandbox",
        "data/quarantine",
    ):
        (root / name).mkdir(mode=0o700)

    monkeypatch.chdir(root)

    restarted = ExecutionSafety(config)

    with pytest.raises(
        PersistentIdentityError,
        match="Persistent directory identity mismatch",
    ):
        Guard.validate(
            restarted._root,
            restarted._directory_identities,
        )


def test_pending_marker_retained_on_replacement(
    restart_environment
):
    from app.core.execution_safety import (
        ExecutionSafety,
    )

    config, root, original = restart_environment

    assert original.reserve() is True

    data = root / "data"
    previous = root / "data.original"

    data.rename(previous)
    data.mkdir(mode=0o700)

    (data / "sandbox").mkdir(mode=0o700)
    (data / "quarantine").mkdir(mode=0o700)

    restarted = ExecutionSafety(config)

    assert (
        previous / original.MARKER
    ).is_file()

    assert not (
        data / original.MARKER
    ).exists()

    with pytest.raises(
        PersistentIdentityError,
        match="Persistent directory identity mismatch",
    ):
        Guard.validate(
            restarted._root,
            restarted._directory_identities,
        )

    assert (
        previous / original.MARKER
    ).is_file()


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"{",
        b"{}",
        b"null",
        b'{"version":1,"version":2}',
    ],
)
def test_corrupted_baseline_after_restart(
    restart_environment, monkeypatch, payload
):
    from app.core.execution_safety import (
        ExecutionSafety,
    )

    config, root, original = restart_environment

    restarted = ExecutionSafety(config)

    monkeypatch.setattr(
        Guard,
        "_read_manifest",
        lambda: payload,
    )

    with pytest.raises(PersistentIdentityError):
        Guard.validate(
            restarted._root,
            restarted._directory_identities,
        )


def test_missing_baseline_after_restart(
    restart_environment, monkeypatch
):
    from app.core.execution_safety import (
        ExecutionSafety,
    )

    config, root, original = restart_environment

    restarted = ExecutionSafety(config)

    def unavailable():
        raise PersistentIdentityError(
            "Trust anchor unavailable"
        )

    monkeypatch.setattr(
        Guard,
        "_read_manifest",
        unavailable,
    )

    with pytest.raises(
        PersistentIdentityError,
        match="Trust anchor unavailable",
    ):
        Guard.validate(
            restarted._root,
            restarted._directory_identities,
        )
