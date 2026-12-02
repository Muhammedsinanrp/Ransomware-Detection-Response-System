"""Permanent simulation-only evidence preservation tests."""

from pathlib import Path
from hashlib import sha256
from types import SimpleNamespace
import os
import stat

import pytest

from app.core.response_manager import (
    ResponseManager,
    ResponseSecurityError,
)


def make_config(simulation=True):
    return SimpleNamespace(
        app=SimpleNamespace(
            simulation_mode=simulation
        ),
        storage=SimpleNamespace(
            quarantine="data/quarantine"
        ),
    )


@pytest.fixture
def environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    sandbox = tmp_path / "data/sandbox"
    quarantine = tmp_path / "data/quarantine"

    sandbox.mkdir(parents=True, mode=0o700)
    quarantine.mkdir(mode=0o700)
    quarantine.chmod(0o700)

    nested = sandbox / "nested"
    nested.mkdir(mode=0o700)

    regular = sandbox / "sample.txt"
    regular.write_bytes(b"Harmless RDRS evidence")

    external = tmp_path / "external.txt"
    external.write_bytes(b"External dummy file")

    return SimpleNamespace(
        root=tmp_path,
        sandbox=sandbox,
        quarantine=quarantine,
        nested=nested,
        regular=regular,
        external=external,
        manager=ResponseManager(make_config()),
    )


def checksum(path):
    return sha256(path.read_bytes()).hexdigest()


def inventory(directory):
    return {
        path.name: (
            path.lstat().st_mode,
            checksum(path),
        )
        for path in directory.iterdir()
        if path.is_file() and not path.is_symlink()
    }


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"Harmless text evidence",
        bytes(range(256)) * 1024,
        b"\x00" * 65536,
        b"A" * 65537,
    ],
    ids=[
        "empty",
        "text",
        "multi_chunk",
        "exact_chunk",
        "chunk_plus_one",
    ],
)
def test_preserve_valid_content(environment, payload):
    source = environment.regular
    source.write_bytes(payload)

    before = source.stat()
    digest = checksum(source)

    result = environment.manager.preserve_evidence(source)

    assert result["action"] == "evidence_preserved"
    assert result["simulation_mode"] is True
    assert result["source_relative_path"] == "sample.txt"
    assert result["size_bytes"] == len(payload)
    assert result["sha256"] == digest

    name = result["evidence_name"]

    assert Path(name).name == name
    assert name.endswith(".bin")

    evidence = environment.quarantine / name

    assert evidence.read_bytes() == payload
    assert checksum(evidence) == digest
    assert not evidence.is_symlink()

    info = evidence.stat()

    assert stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_uid == os.geteuid()
    assert info.st_nlink == 1

    after = source.stat()

    assert source.read_bytes() == payload
    assert before.st_ino == after.st_ino
    assert before.st_size == after.st_size
    assert before.st_mtime_ns == after.st_mtime_ns
    assert before.st_ctime_ns == after.st_ctime_ns

    assert list(environment.quarantine.iterdir()) == [
        evidence
    ]


def test_nested_source(environment):
    source = environment.nested / "nested.txt"
    source.write_bytes(b"Nested evidence")

    result = environment.manager.preserve_evidence(source)

    assert result["source_relative_path"] == (
        "nested/nested.txt"
    )

    evidence = (
        environment.quarantine / result["evidence_name"]
    )

    assert evidence.read_bytes() == source.read_bytes()


def test_relative_source(environment):
    result = environment.manager.preserve_evidence(
        "data/sandbox/sample.txt"
    )

    assert result["source_relative_path"] == "sample.txt"
    assert result["sha256"] == checksum(environment.regular)


def test_external_source_rejected(environment):
    before = checksum(environment.external)

    with pytest.raises(
        ResponseSecurityError,
        match="Source outside sandbox",
    ):
        environment.manager.preserve_evidence(
            environment.external
        )

    assert checksum(environment.external) == before
    assert not list(environment.quarantine.iterdir())


def test_symlink_rejected(environment):
    link = environment.sandbox / "symbolic.txt"
    link.symlink_to(environment.external)

    with pytest.raises(
        ResponseSecurityError,
        match="Source must be a regular file",
    ):
        environment.manager.preserve_evidence(link)

    assert link.is_symlink()
    assert not list(environment.quarantine.iterdir())


def test_hardlink_rejected(environment):
    link = environment.sandbox / "hardlink.txt"
    os.link(environment.external, link)

    with pytest.raises(
        ResponseSecurityError,
        match="Hardlinked source rejected",
    ):
        environment.manager.preserve_evidence(link)

    assert not list(environment.quarantine.iterdir())


def test_oversized_source_rejected(environment):
    with environment.regular.open("wb") as handle:
        handle.truncate(
            environment.manager.MAX_FILE_BYTES + 1
        )

    with pytest.raises(
        ResponseSecurityError,
        match="Source exceeds file size limit",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert not list(environment.quarantine.iterdir())


@pytest.mark.parametrize(
    "mode",
    [0o755, 0o775, 0o777, 0o750],
)
def test_insecure_quarantine_rejected(environment, mode):
    environment.quarantine.chmod(mode)

    try:
        with pytest.raises(
            ResponseSecurityError,
            match="Private quarantine directory required",
        ):
            environment.manager.preserve_evidence(
                environment.regular
            )

        assert not list(environment.quarantine.iterdir())

    finally:
        environment.quarantine.chmod(0o700)


def test_disabled_simulation_rejected(environment):
    with pytest.raises(
        ResponseSecurityError,
        match="Simulation mode required",
    ):
        ResponseManager(make_config(False))

    assert not list(environment.quarantine.iterdir())


def test_storage_limit_empty_directory(
    environment, monkeypatch
):
    monkeypatch.setattr(
        environment.manager,
        "MAX_STORAGE_BYTES",
        1,
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Quarantine storage limit exceeded",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert not list(environment.quarantine.iterdir())


def test_storage_limit_existing_evidence(
    environment, monkeypatch
):
    existing = environment.quarantine / "existing.bin"
    existing.write_bytes(b"Existing dummy evidence")
    existing.chmod(0o600)

    before = inventory(environment.quarantine)

    monkeypatch.setattr(
        environment.manager,
        "MAX_STORAGE_BYTES",
        existing.stat().st_size,
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Quarantine storage limit exceeded",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert inventory(environment.quarantine) == before


def test_insufficient_free_space(
    environment, monkeypatch
):
    monkeypatch.setattr(
        os,
        "fstatvfs",
        lambda fd: SimpleNamespace(
            f_bavail=0,
            f_frsize=4096,
        ),
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Insufficient free disk space",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert not list(environment.quarantine.iterdir())


def test_entry_limit(environment, monkeypatch):
    existing = environment.quarantine / "existing.bin"
    existing.write_bytes(b"Existing evidence")
    existing.chmod(0o600)

    before = inventory(environment.quarantine)

    monkeypatch.setattr(
        environment.manager,
        "MAX_STORAGE_ENTRIES",
        1,
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Quarantine entry limit exceeded",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert inventory(environment.quarantine) == before


def test_unexpected_quarantine_permissions(environment):
    existing = environment.quarantine / "unsafe.bin"
    existing.write_bytes(b"Dummy evidence")
    existing.chmod(0o644)

    before = inventory(environment.quarantine)

    with pytest.raises(
        ResponseSecurityError,
        match="Unexpected quarantine entry",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert inventory(environment.quarantine) == before


def test_quarantine_symlink_rejected(environment):
    link = environment.quarantine / "unsafe.bin"
    link.symlink_to(environment.external)

    before = checksum(environment.external)

    with pytest.raises(
        ResponseSecurityError,
        match="Unexpected quarantine entry",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert link.is_symlink()
    assert checksum(environment.external) == before
    assert list(environment.quarantine.iterdir()) == [link]


def test_quarantine_subdirectory_rejected(environment):
    directory = environment.quarantine / "unexpected"
    directory.mkdir(mode=0o700)

    with pytest.raises(
        ResponseSecurityError,
        match="Unexpected quarantine entry",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert list(environment.quarantine.iterdir()) == [
        directory
    ]


def test_quarantine_hardlink_rejected(environment):
    link = environment.quarantine / "unsafe.bin"
    os.link(environment.external, link)

    before = checksum(environment.external)

    with pytest.raises(
        ResponseSecurityError,
        match="Unexpected quarantine entry",
    ):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert checksum(environment.external) == before
    assert link.stat().st_nlink == 2


def test_multiple_copies_preserve_existing_evidence(
    environment
):
    first = environment.manager.preserve_evidence(
        environment.regular
    )

    before = inventory(environment.quarantine)

    second = environment.manager.preserve_evidence(
        environment.regular
    )

    assert first["evidence_name"] != second["evidence_name"]
    assert first["sha256"] == second["sha256"]

    after = inventory(environment.quarantine)

    assert len(after) == 2

    for name, details in before.items():
        assert after[name] == details



# Batch B: Failure injection and integrity verification.

def assert_copy_rejected(
    environment, exception, message
):
    before = set(
        environment.quarantine.iterdir()
    )

    original_inventory = inventory(
        environment.quarantine
    )

    with pytest.raises(exception, match=message):
        environment.manager.preserve_evidence(
            environment.regular
        )

    assert set(
        environment.quarantine.iterdir()
    ) == before

    assert inventory(
        environment.quarantine
    ) == original_inventory


def is_source_descriptor(environment, fd):
    opened = os.fstat(fd)
    source = environment.regular.stat()

    return (
        opened.st_dev,
        opened.st_ino,
    ) == (
        source.st_dev,
        source.st_ino,
    )


def test_partial_write_recovery(
    environment, monkeypatch
):
    payload = b"Harmless evidence\n" * 8192
    environment.regular.write_bytes(payload)

    original_write = os.write
    calls = 0

    def short_write(fd, content):
        nonlocal calls
        calls += 1

        return original_write(
            fd, content[:4096]
        )

    monkeypatch.setattr(os, "write", short_write)

    result = environment.manager.preserve_evidence(
        environment.regular
    )

    evidence = (
        environment.quarantine
        / result["evidence_name"]
    )

    assert calls > 1
    assert evidence.read_bytes() == payload
    assert result["sha256"] == checksum(
        environment.regular
    )
    assert result["size_bytes"] == len(payload)
    assert list(environment.quarantine.iterdir()) == [
        evidence
    ]


def test_zero_byte_write_rejected(
    environment, monkeypatch
):
    monkeypatch.setattr(
        os, "write", lambda fd, content: 0
    )

    assert_copy_rejected(
        environment,
        OSError,
        "Incomplete evidence write",
    )


def test_disk_write_failure_cleanup(
    environment, monkeypatch
):
    import errno

    def fail_write(fd, content):
        raise OSError(
            errno.ENOSPC,
            "Injected disk write failure",
        )

    monkeypatch.setattr(os, "write", fail_write)

    assert_copy_rejected(
        environment,
        OSError,
        "Injected disk write failure",
    )


def test_source_read_failure_cleanup(
    environment, monkeypatch
):
    import errno

    original_read = os.read

    def fail_read(fd, size):
        if is_source_descriptor(environment, fd):
            raise OSError(
                errno.EIO,
                "Injected source read failure",
            )

        return original_read(fd, size)

    monkeypatch.setattr(os, "read", fail_read)

    assert_copy_rejected(
        environment,
        OSError,
        "Injected source read failure",
    )


def test_source_growth_rejected(
    environment, monkeypatch
):
    original_read = os.read
    changed = False

    def growing_read(fd, size):
        nonlocal changed

        if (
            is_source_descriptor(environment, fd)
            and not changed
        ):
            changed = True

            with environment.regular.open("ab") as handle:
                handle.write(b"Dummy growth")

        return original_read(fd, size)

    monkeypatch.setattr(os, "read", growing_read)

    assert_copy_rejected(
        environment,
        ResponseSecurityError,
        "Source grew during evidence copy",
    )

    assert changed


def test_source_truncation_rejected(
    environment, monkeypatch
):
    original_read = os.read
    changed = False

    def shrinking_read(fd, size):
        nonlocal changed

        if (
            is_source_descriptor(environment, fd)
            and not changed
        ):
            changed = True

            with environment.regular.open("r+b") as handle:
                handle.truncate(1)

        return original_read(fd, size)

    monkeypatch.setattr(os, "read", shrinking_read)

    assert_copy_rejected(
        environment,
        ResponseSecurityError,
        "Source size changed during evidence copy",
    )

    assert changed


def test_same_size_source_modification(
    environment, monkeypatch
):
    original_read = os.read
    changed = False

    def changing_read(fd, size):
        nonlocal changed

        if (
            is_source_descriptor(environment, fd)
            and not changed
        ):
            changed = True
            before = environment.regular.stat()

            with environment.regular.open("r+b") as handle:
                handle.write(b"X")

            os.utime(
                environment.regular,
                ns=(
                    before.st_atime_ns,
                    before.st_mtime_ns + 1000000000,
                ),
            )

        return original_read(fd, size)

    monkeypatch.setattr(os, "read", changing_read)

    assert_copy_rejected(
        environment,
        ResponseSecurityError,
        "Source changed during evidence copy",
    )

    assert changed


def test_evidence_integrity_mismatch(
    environment, monkeypatch
):
    original_read = os.read
    changed = False

    def corrupted_read(fd, size):
        nonlocal changed

        content = original_read(fd, size)

        if (
            content
            and not is_source_descriptor(environment, fd)
            and not changed
        ):
            changed = True

            return bytes(
                [content[0] ^ 1]
            ) + content[1:]

        return content

    monkeypatch.setattr(os, "read", corrupted_read)

    assert_copy_rejected(
        environment,
        ResponseSecurityError,
        "Evidence integrity verification failed",
    )

    assert changed


def test_evidence_fsync_failure(
    environment, monkeypatch
):
    import errno

    def fail_fsync(fd):
        raise OSError(
            errno.EIO,
            "Injected evidence fsync failure",
        )

    monkeypatch.setattr(os, "fsync", fail_fsync)

    assert_copy_rejected(
        environment,
        OSError,
        "Injected evidence fsync failure",
    )


def test_publication_failure_cleanup(
    environment, monkeypatch
):
    import errno

    def fail_link(*args, **kwargs):
        raise OSError(
            errno.EIO,
            "Injected publication failure",
        )

    monkeypatch.setattr(os, "link", fail_link)

    assert_copy_rejected(
        environment,
        OSError,
        "Injected publication failure",
    )


def test_destination_collision_preserved(
    environment, monkeypatch
):
    import uuid

    token = "a" * 32

    existing = (
        environment.quarantine
        / f"{token}.bin"
    )

    existing.write_bytes(
        b"Existing harmless evidence"
    )

    existing.chmod(0o600)

    before = checksum(existing)

    monkeypatch.setattr(
        uuid,
        "uuid4",
        lambda: SimpleNamespace(hex=token),
    )

    assert_copy_rejected(
        environment,
        FileExistsError,
        "File exists",
    )

    assert checksum(existing) == before


def test_evidence_size_verification_failure(
    environment, monkeypatch
):
    original_read = os.read
    changed = False

    def expanded_read(fd, size):
        nonlocal changed

        content = original_read(fd, size)

        if (
            content
            and not is_source_descriptor(environment, fd)
            and not changed
        ):
            changed = True
            return content + b"X"

        return content

    monkeypatch.setattr(os, "read", expanded_read)

    assert_copy_rejected(
        environment,
        ResponseSecurityError,
        "Evidence size verification failed",
    )

    assert changed


def test_source_changed_during_verification(
    environment, monkeypatch
):
    original_read = os.read
    changed = False

    def changing_read(fd, size):
        nonlocal changed

        if (
            not is_source_descriptor(environment, fd)
            and not changed
        ):
            changed = True

            before = environment.regular.stat()

            with environment.regular.open("r+b") as handle:
                handle.write(b"X")

            os.utime(
                environment.regular,
                ns=(
                    before.st_atime_ns,
                    before.st_mtime_ns + 1000000000,
                ),
            )

        return original_read(fd, size)

    monkeypatch.setattr(os, "read", changing_read)

    assert_copy_rejected(
        environment,
        ResponseSecurityError,
        "Source changed during evidence verification",
    )

    assert changed



# Batch C: Concurrency and rollback security.

def test_concurrent_evidence_preservation(environment):
    from concurrent.futures import ThreadPoolExecutor

    payload = b"Harmless concurrent evidence\n" * 4096
    environment.regular.write_bytes(payload)

    digest = checksum(environment.regular)

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(
            executor.map(
                environment.manager.preserve_evidence,
                [environment.regular] * 8,
            )
        )

    names = {
        result["evidence_name"]
        for result in results
    }

    assert len(names) == 8

    assert {
        path.name
        for path in environment.quarantine.iterdir()
    } == names

    for result in results:
        evidence = (
            environment.quarantine
            / result["evidence_name"]
        )

        assert result["sha256"] == digest
        assert result["size_bytes"] == len(payload)
        assert result["simulation_mode"] is True

        assert evidence.read_bytes() == payload
        assert checksum(evidence) == digest

        info = evidence.stat()

        assert info.st_nlink == 1
        assert stat.S_IMODE(info.st_mode) == 0o600

    assert checksum(environment.regular) == digest


def test_concurrent_storage_enforcement(
    environment, monkeypatch
):
    from concurrent.futures import ThreadPoolExecutor

    payload = b"Harmless quota evidence\n" * 4096

    environment.regular.write_bytes(payload)

    monkeypatch.setattr(
        environment.manager,
        "MAX_STORAGE_BYTES",
        len(payload) * 2,
    )

    def worker(_):
        try:
            environment.manager.preserve_evidence(
                environment.regular
            )

            return "copied"

        except ResponseSecurityError as error:
            assert (
                "Quarantine storage limit exceeded"
                in str(error)
            )

            return "rejected"

    with ThreadPoolExecutor(max_workers=6) as executor:
        outcomes = list(
            executor.map(worker, range(6))
        )

    assert outcomes.count("copied") == 2
    assert outcomes.count("rejected") == 4

    entries = list(
        environment.quarantine.iterdir()
    )

    assert len(entries) == 2

    assert sum(
        path.stat().st_size
        for path in entries
    ) == len(payload) * 2

    assert all(
        path.read_bytes() == payload
        for path in entries
    )

    assert environment.regular.read_bytes() == payload


def test_directory_fsync_failure_rollback(
    environment, monkeypatch
):
    import errno

    original_fsync = os.fsync
    triggered = False

    first = environment.manager.preserve_evidence(
        environment.regular
    )

    existing = (
        environment.quarantine
        / first["evidence_name"]
    )

    digest = checksum(existing)

    def failing_fsync(fd):
        nonlocal triggered

        if stat.S_ISDIR(os.fstat(fd).st_mode):
            triggered = True

            raise OSError(
                errno.EIO,
                "Injected directory fsync failure",
            )

        return original_fsync(fd)

    monkeypatch.setattr(
        os, "fsync", failing_fsync
    )

    assert_copy_rejected(
        environment,
        OSError,
        "Injected directory fsync failure",
    )

    assert triggered
    assert checksum(existing) == digest

    assert list(
        environment.quarantine.iterdir()
    ) == [existing]


def test_staging_unlink_failure_recovery(
    environment, monkeypatch
):
    import errno

    original_unlink = os.unlink
    triggered = False

    def failing_unlink(path, *args, **kwargs):
        nonlocal triggered

        if (
            str(path).endswith(".tmp")
            and not triggered
        ):
            triggered = True

            raise OSError(
                errno.EIO,
                "Injected staging unlink failure",
            )

        return original_unlink(
            path, *args, **kwargs
        )

    monkeypatch.setattr(
        os, "unlink", failing_unlink
    )

    assert_copy_rejected(
        environment,
        OSError,
        "Injected staging unlink failure",
    )

    assert triggered

    assert not list(
        environment.quarantine.iterdir()
    )


def test_temporary_filename_collision(
    environment, monkeypatch
):
    import uuid

    token = "b" * 32

    existing = (
        environment.quarantine
        / f".{token}.tmp"
    )

    existing.write_bytes(
        b"Existing harmless staging evidence"
    )

    existing.chmod(0o600)

    digest = checksum(existing)

    monkeypatch.setattr(
        uuid,
        "uuid4",
        lambda: SimpleNamespace(hex=token),
    )

    assert_copy_rejected(
        environment,
        FileExistsError,
        "File exists",
    )

    assert checksum(existing) == digest

    assert list(
        environment.quarantine.iterdir()
    ) == [existing]


def test_copy_descriptor_cleanup(
    environment, monkeypatch
):
    descriptors = Path("/proc/self/fd")

    before = len(list(descriptors.iterdir()))

    digest = checksum(environment.regular)

    for _ in range(10):
        result = environment.manager.preserve_evidence(
            environment.regular
        )

        assert result["sha256"] == digest

    with monkeypatch.context() as injected:
        injected.setattr(
            os, "write", lambda fd, content: 0
        )

        for _ in range(10):
            assert_copy_rejected(
                environment,
                OSError,
                "Incomplete evidence write",
            )

    after = len(list(descriptors.iterdir()))

    assert before == after

    entries = list(
        environment.quarantine.iterdir()
    )

    assert len(entries) == 10

    assert all(
        path.name.endswith(".bin")
        and checksum(path) == digest
        for path in entries
    )


def test_successful_copy_after_failure(
    environment, monkeypatch
):
    original_hash = checksum(
        environment.regular
    )

    with monkeypatch.context() as injected:
        injected.setattr(
            os, "write", lambda fd, content: 0
        )

        assert_copy_rejected(
            environment,
            OSError,
            "Incomplete evidence write",
        )

    assert not list(
        environment.quarantine.iterdir()
    )

    result = environment.manager.preserve_evidence(
        environment.regular
    )

    evidence = (
        environment.quarantine
        / result["evidence_name"]
    )

    assert result["sha256"] == original_hash
    assert checksum(evidence) == original_hash
    assert checksum(environment.regular) == original_hash

    assert list(
        environment.quarantine.iterdir()
    ) == [evidence]


def test_quarantine_permission_change_during_copy(
    environment, monkeypatch
):
    original_copy = (
        environment.manager._copy_and_verify
    )

    triggered = False

    def changing_permissions(*args, **kwargs):
        nonlocal triggered

        result = original_copy(*args, **kwargs)

        environment.quarantine.chmod(0o750)
        triggered = True

        return result

    monkeypatch.setattr(
        environment.manager,
        "_copy_and_verify",
        changing_permissions,
    )

    original_hash = checksum(
        environment.regular
    )

    try:
        assert_copy_rejected(
            environment,
            ResponseSecurityError,
            "Private quarantine directory required",
        )

        assert triggered

        assert not list(
            environment.quarantine.iterdir()
        )

        assert checksum(
            environment.regular
        ) == original_hash

    finally:
        environment.quarantine.chmod(0o700)
