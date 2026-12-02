"""Permanent secure metadata storage tests."""

import json
import os
import stat

from datetime import datetime, timezone
from hashlib import sha256
from types import SimpleNamespace
from uuid import uuid1, uuid4

import pytest

from pydantic import ValidationError
from app.core.evidence_metadata import EvidenceMetadata
from app.core.evidence_metadata_store import EvidenceMetadataStore
from app.core.response_manager import ResponseSecurityError


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    directory = tmp_path / "data" / "evidence_metadata"
    directory.mkdir(parents=True, mode=0o700)
    directory.chmod(0o700)

    config = SimpleNamespace(
        app=SimpleNamespace(simulation_mode=True)
    )

    store = EvidenceMetadataStore(config)

    return SimpleNamespace(
        root=tmp_path,
        directory=directory,
        config=config,
        store=store,
    )


@pytest.fixture
def record():
    payload = b"Harmless metadata storage test"
    digest = sha256(payload).hexdigest()

    return EvidenceMetadata(
        evidence_id=uuid4(),
        incident_id=1,
        source_relative_path="data/sandbox/sample.txt",
        evidence_name=f"{digest}.bin",
        sha256=digest,
        size_bytes=len(payload),
        collected_at=datetime.now(timezone.utc),
        action="evidence_preserved",
        simulation_mode=True,
    )


def record_path(workspace, record):
    return workspace.directory / f"{record.evidence_id.hex}.json"


def inventory(workspace):
    result = {}

    for path in workspace.directory.iterdir():
        info = path.lstat()

        if stat.S_ISLNK(info.st_mode):
            content = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            content = sha256(path.read_bytes()).hexdigest()
        else:
            content = None

        result[path.name] = (
            info.st_mode,
            info.st_ino,
            info.st_nlink,
            info.st_size,
            content,
        )

    return result


def test_save_and_load(workspace, record):
    name = workspace.store.save(record)

    assert name == f"{record.evidence_id.hex}.json"
    assert workspace.store.load(record.evidence_id) == record


def test_json_serialization(workspace, record):
    workspace.store.save(record)
    path = record_path(workspace, record)

    payload = json.loads(path.read_text())

    assert payload == record.model_dump(mode="json")


def test_secure_permissions(workspace, record):
    workspace.store.save(record)
    info = record_path(workspace, record).stat()

    assert stat.S_ISREG(info.st_mode)
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_uid == os.geteuid()
    assert info.st_nlink == 1

    directory = workspace.directory.stat()

    assert stat.S_IMODE(directory.st_mode) == 0o700
    assert directory.st_uid == os.geteuid()


def test_fresh_store_persistence(workspace, record):
    workspace.store.save(record)

    fresh = EvidenceMetadataStore(workspace.config)

    assert fresh.load(record.evidence_id) == record


def test_duplicate_uuid_rejected(workspace, record):
    workspace.store.save(record)
    before = inventory(workspace)

    with pytest.raises(FileExistsError):
        workspace.store.save(record)

    assert inventory(workspace) == before


def test_duplicate_uuid_modified_record(workspace, record):
    workspace.store.save(record)
    before = inventory(workspace)

    changed = record.model_copy(
        update={"incident_id": 999}
    )

    with pytest.raises(FileExistsError):
        workspace.store.save(changed)

    assert inventory(workspace) == before
    assert workspace.store.load(record.evidence_id) == record


def test_reused_evidence_separate_metadata(workspace, record):
    workspace.store.save(record)

    reused = record.model_copy(
        update={
            "evidence_id": uuid4(),
            "incident_id": 2,
            "source_relative_path": "data/sandbox/other.txt",
            "action": "evidence_reused",
        }
    )

    workspace.store.save(reused)

    assert workspace.store.load(record.evidence_id) == record
    assert workspace.store.load(reused.evidence_id) == reused
    assert record.sha256 == reused.sha256
    assert len(inventory(workspace)) == 2


def test_optional_incident(workspace, record):
    changed = record.model_copy(
        update={"incident_id": None}
    )

    workspace.store.save(changed)

    assert workspace.store.load(changed.evidence_id) == changed


def test_empty_evidence_metadata(workspace, record):
    digest = sha256(b"").hexdigest()

    changed = record.model_copy(
        update={
            "size_bytes": 0,
            "sha256": digest,
            "evidence_name": f"{digest}.bin",
        }
    )

    workspace.store.save(changed)

    assert workspace.store.load(changed.evidence_id) == changed


def test_missing_record(workspace):
    with pytest.raises(FileNotFoundError):
        workspace.store.load(uuid4())

    assert inventory(workspace) == {}


def test_missing_directory(workspace, record):
    workspace.directory.rmdir()

    with pytest.raises(FileNotFoundError):
        workspace.store.save(record)

    assert not workspace.directory.exists()


@pytest.mark.parametrize("value", [False, 1, "true", None])
def test_simulation_mode_required(workspace, value):
    config = SimpleNamespace(
        app=SimpleNamespace(simulation_mode=value)
    )

    with pytest.raises(ResponseSecurityError):
        EvidenceMetadataStore(config)


@pytest.mark.parametrize("value", [None, {}, "invalid", 1])
def test_invalid_record_type(workspace, value):
    with pytest.raises(ResponseSecurityError):
        workspace.store.save(value)

    assert inventory(workspace) == {}


@pytest.mark.parametrize("value", [None, "invalid", uuid1(), 1])
def test_invalid_uuid(workspace, value):
    with pytest.raises(ResponseSecurityError):
        workspace.store.load(value)

    assert inventory(workspace) == {}


@pytest.mark.parametrize("mode", [0o755, 0o750, 0o775])
def test_unsafe_directory_permissions(workspace, record, mode):
    workspace.directory.chmod(mode)

    try:
        with pytest.raises(ResponseSecurityError):
            workspace.store.save(record)

        with pytest.raises(ResponseSecurityError):
            workspace.store.load(record.evidence_id)
    finally:
        workspace.directory.chmod(0o700)

    assert inventory(workspace) == {}


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o666, 0o400])
def test_unsafe_file_permissions(workspace, record, mode):
    workspace.store.save(record)

    path = record_path(workspace, record)
    path.chmod(mode)

    with pytest.raises(ResponseSecurityError):
        workspace.store.load(record.evidence_id)


def test_metadata_directory_symlink(workspace, record):
    external = workspace.root / "isolated_external"
    external.mkdir(mode=0o700)

    workspace.directory.rmdir()
    workspace.directory.symlink_to(
        external, target_is_directory=True
    )

    with pytest.raises(OSError):
        workspace.store.save(record)

    assert list(external.iterdir()) == []


def test_metadata_file_symlink(workspace, record):
    external = workspace.root / "external.json"
    external.write_text(record.model_dump_json())
    external.chmod(0o600)

    path = record_path(workspace, record)
    path.symlink_to(external)

    before = inventory(workspace)

    with pytest.raises(OSError):
        workspace.store.load(record.evidence_id)

    assert inventory(workspace) == before


def test_metadata_file_hardlink(workspace, record):
    workspace.store.save(record)

    path = record_path(workspace, record)
    os.link(path, workspace.root / "linked.json")

    with pytest.raises(ResponseSecurityError):
        workspace.store.load(record.evidence_id)


def test_metadata_fifo_rejected(workspace, record):
    path = record_path(workspace, record)
    os.mkfifo(path, 0o600)

    with pytest.raises(ResponseSecurityError):
        workspace.store.load(record.evidence_id)


def test_metadata_directory_candidate(workspace, record):
    path = record_path(workspace, record)
    path.mkdir(mode=0o700)

    with pytest.raises(ResponseSecurityError):
        workspace.store.load(record.evidence_id)


@pytest.mark.parametrize(
    "payload",
    [b"", b"x" * 32769],
    ids=["empty", "oversized"],
)
def test_invalid_metadata_size(workspace, record, payload):
    path = record_path(workspace, record)
    path.write_bytes(payload)
    path.chmod(0o600)

    with pytest.raises(ResponseSecurityError):
        workspace.store.load(record.evidence_id)


def test_corrupt_json(workspace, record):
    path = record_path(workspace, record)
    path.write_bytes(b"invalid-json")
    path.chmod(0o600)

    with pytest.raises(ValidationError):
        workspace.store.load(record.evidence_id)


def test_metadata_identity_mismatch(workspace, record):
    changed = record.model_copy(
        update={"evidence_id": uuid4()}
    )

    path = record_path(workspace, record)
    path.write_text(changed.model_dump_json())
    path.chmod(0o600)

    with pytest.raises(
        ResponseSecurityError,
        match="Metadata identity mismatch",
    ):
        workspace.store.load(record.evidence_id)


@pytest.mark.parametrize(
    "field,value",
    [
        ("simulation_mode", False),
        ("incident_id", -1),
        ("schema_version", True),
        ("schema_version", 1.0),
        ("source_relative_path", "data/outside/file.txt"),
    ],
)
def test_invalid_persisted_metadata(
    workspace, record, field, value
):
    payload = record.model_dump(mode="json")
    payload[field] = value

    path = record_path(workspace, record)
    path.write_text(json.dumps(payload))
    path.chmod(0o600)

    with pytest.raises(ValidationError):
        workspace.store.load(record.evidence_id)


def test_invalid_model_copy_rejected(workspace, record):
    changed = record.model_copy(
        update={"incident_id": -1}
    )

    with pytest.raises(ValidationError):
        workspace.store.save(changed)

    assert inventory(workspace) == {}


def test_no_staging_files_after_success(workspace, record):
    workspace.store.save(record)

    assert set(inventory(workspace)) == {
        f"{record.evidence_id.hex}.json"
    }


def test_save_record_size_limit(
    workspace, record, monkeypatch
):
    monkeypatch.setattr(
        EvidenceMetadataStore,
        "MAX_RECORD_BYTES",
        10,
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Metadata record too large",
    ):
        workspace.store.save(record)

    assert inventory(workspace) == {}


# Batch B2: Failure injection and atomic rollback.

import errno


def test_partial_metadata_write(
    workspace, record, monkeypatch
):
    real_write = os.write
    calls = []

    def partial_write(fd, payload):
        calls.append(len(payload))
        return real_write(fd, payload[:17])

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", partial_write)
        workspace.store.save(record)

    assert len(calls) > 1
    assert workspace.store.load(record.evidence_id) == record
    assert len(inventory(workspace)) == 1


def test_zero_metadata_write(
    workspace, record, monkeypatch
):
    with monkeypatch.context() as patch:
        patch.setattr(os, "write", lambda fd, data: 0)

        with pytest.raises(
            OSError, match="Incomplete metadata write"
        ):
            workspace.store.save(record)

    assert inventory(workspace) == {}


@pytest.mark.parametrize(
    "error_code",
    [errno.ENOSPC, errno.EACCES, errno.EIO],
)
def test_metadata_write_failure(
    workspace, record, monkeypatch, error_code
):
    existing = record.model_copy(
        update={"evidence_id": uuid4()}
    )

    workspace.store.save(existing)
    before = inventory(workspace)

    def fail_write(fd, payload):
        raise OSError(error_code, "Injected write failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", fail_write)

        with pytest.raises(OSError) as error:
            workspace.store.save(record)

        assert error.value.errno == error_code

    assert inventory(workspace) == before
    assert workspace.store.load(existing.evidence_id) == existing

    workspace.store.save(record)
    assert workspace.store.load(record.evidence_id) == record


def test_metadata_file_fsync_failure(
    workspace, record, monkeypatch
):
    real_fsync = os.fsync

    def fail_file_fsync(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "File fsync failure")

        return real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_file_fsync)

        with pytest.raises(OSError, match="File fsync failure"):
            workspace.store.save(record)

    assert inventory(workspace) == {}


def test_metadata_directory_fsync_rollback(
    workspace, record, monkeypatch
):
    existing = record.model_copy(
        update={"evidence_id": uuid4()}
    )

    workspace.store.save(existing)
    before = inventory(workspace)

    real_fsync = os.fsync
    failures = []

    def fail_directory_once(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode) and not failures:
            failures.append(True)
            raise OSError(errno.EIO, "Directory fsync failure")

        return real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_directory_once)

        with pytest.raises(
            OSError, match="Directory fsync failure"
        ):
            workspace.store.save(record)

    assert failures == [True]
    assert inventory(workspace) == before
    assert workspace.store.load(existing.evidence_id) == existing

    workspace.store.save(record)
    assert workspace.store.load(record.evidence_id) == record


def test_metadata_link_failure(
    workspace, record, monkeypatch
):
    def fail_link(*args, **kwargs):
        raise OSError(errno.EIO, "Link failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "link", fail_link)

        with pytest.raises(OSError, match="Link failure"):
            workspace.store.save(record)

    assert inventory(workspace) == {}


def test_metadata_staging_unlink_rollback(
    workspace, record, monkeypatch
):
    real_unlink = os.unlink
    failures = []

    def fail_staging_once(path, *args, **kwargs):
        if str(path).endswith(".tmp") and not failures:
            failures.append(True)
            raise OSError(errno.EIO, "Staging unlink failure")

        return real_unlink(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "unlink", fail_staging_once)

        with pytest.raises(
            OSError, match="Staging unlink failure"
        ):
            workspace.store.save(record)

    assert failures == [True]
    assert inventory(workspace) == {}


def test_metadata_read_failure(
    workspace, record, monkeypatch
):
    workspace.store.save(record)
    before = inventory(workspace)

    def fail_read(fd, size):
        raise OSError(errno.EIO, "Read failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "read", fail_read)

        with pytest.raises(OSError, match="Read failure"):
            workspace.store.load(record.evidence_id)

    assert inventory(workspace) == before
    assert workspace.store.load(record.evidence_id) == record


def test_metadata_read_growth_limit(
    workspace, record, monkeypatch
):
    workspace.store.save(record)
    before = inventory(workspace)

    def oversized_read(fd, size):
        return b"x" * 4096

    with monkeypatch.context() as patch:
        patch.setattr(os, "read", oversized_read)

        with pytest.raises(
            ResponseSecurityError,
            match="Metadata record too large",
        ):
            workspace.store.load(record.evidence_id)

    assert inventory(workspace) == before


def test_metadata_signature_change(
    workspace, record, monkeypatch
):
    workspace.store.save(record)
    before = inventory(workspace)

    real_fstat = os.fstat
    calls = []

    def changed_fstat(fd):
        info = real_fstat(fd)

        if stat.S_ISREG(info.st_mode):
            calls.append(True)

            if len(calls) == 2:
                return SimpleNamespace(
                    st_mode=info.st_mode,
                    st_uid=info.st_uid,
                    st_nlink=info.st_nlink,
                    st_size=info.st_size,
                    st_mtime_ns=info.st_mtime_ns + 1,
                    st_ctime_ns=info.st_ctime_ns,
                )

        return info

    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", changed_fstat)

        with pytest.raises(
            ResponseSecurityError,
            match="Metadata changed during read",
        ):
            workspace.store.load(record.evidence_id)

    assert len(calls) == 2
    assert inventory(workspace) == before
    assert workspace.store.load(record.evidence_id) == record


def test_metadata_directory_permission_change(
    workspace, record, monkeypatch
):
    real_write = os.write

    def changed_directory_write(fd, payload):
        written = real_write(fd, payload)
        workspace.directory.chmod(0o750)
        return written

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "write", changed_directory_write)

            with pytest.raises(
                ResponseSecurityError,
                match="Private metadata directory required",
            ):
                workspace.store.save(record)
    finally:
        workspace.directory.chmod(0o700)

    assert inventory(workspace) == {}


# Batch B3: Concurrency, ownership and resource safety.

import multiprocessing

from concurrent.futures import (
    ThreadPoolExecutor,
    ProcessPoolExecutor,
)
from pathlib import Path
from threading import Barrier


def unique_records(record, count):
    return [
        record.model_copy(
            update={
                "evidence_id": uuid4(),
                "incident_id": index + 1,
            }
        )
        for index in range(count)
    ]


def save_outcome(store, record):
    try:
        store.save(record)
        return "saved"
    except FileExistsError:
        return "duplicate"


def process_save(record):
    config = SimpleNamespace(
        app=SimpleNamespace(simulation_mode=True)
    )

    store = EvidenceMetadataStore(config)

    return save_outcome(store, record)


def verify_records(workspace, records):
    expected = {
        f"{record.evidence_id.hex}.json"
        for record in records
    }

    assert set(inventory(workspace)) == expected

    fresh = EvidenceMetadataStore(workspace.config)

    for record in records:
        assert fresh.load(record.evidence_id) == record

        info = record_path(workspace, record).stat()

        assert stat.S_IMODE(info.st_mode) == 0o600
        assert info.st_nlink == 1
        assert info.st_uid == os.geteuid()


def test_thread_unique_metadata(workspace, record):
    records = unique_records(record, 16)

    with ThreadPoolExecutor(max_workers=8) as pool:
        names = list(
            pool.map(workspace.store.save, records)
        )

    assert len(set(names)) == 16

    verify_records(workspace, records)


def test_thread_duplicate_metadata(workspace, record):
    barrier = Barrier(8, timeout=10)

    def worker():
        barrier.wait()
        return save_outcome(workspace.store, record)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(worker)
            for _ in range(8)
        ]

        outcomes = [
            future.result(timeout=15)
            for future in futures
        ]

    assert outcomes.count("saved") == 1
    assert outcomes.count("duplicate") == 7

    verify_records(workspace, [record])


def test_thread_concurrent_reads(workspace, record):
    workspace.store.save(record)

    before = inventory(workspace)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(
            pool.map(
                workspace.store.load,
                [record.evidence_id] * 32,
            )
        )

    assert results == [record] * 32
    assert inventory(workspace) == before


def test_thread_mixed_reads_writes(workspace, record):
    workspace.store.save(record)

    records = unique_records(record, 8)

    with ThreadPoolExecutor(max_workers=8) as pool:
        reads = [
            pool.submit(
                workspace.store.load,
                record.evidence_id,
            )
            for _ in range(8)
        ]

        writes = [
            pool.submit(workspace.store.save, item)
            for item in records
        ]

        assert all(
            future.result(timeout=15) == record
            for future in reads
        )

        assert len({
            future.result(timeout=15)
            for future in writes
        }) == 8

    verify_records(workspace, [record, *records])


def test_process_unique_metadata(workspace, record):
    records = unique_records(record, 8)

    context = multiprocessing.get_context("fork")

    with ProcessPoolExecutor(
        max_workers=4,
        mp_context=context,
    ) as pool:
        outcomes = list(
            pool.map(process_save, records, timeout=30)
        )

    assert outcomes == ["saved"] * 8

    verify_records(workspace, records)


def test_process_duplicate_metadata(workspace, record):
    context = multiprocessing.get_context("fork")

    with ProcessPoolExecutor(
        max_workers=4,
        mp_context=context,
    ) as pool:
        outcomes = list(
            pool.map(
                process_save,
                [record] * 8,
                timeout=30,
            )
        )

    assert outcomes.count("saved") == 1
    assert outcomes.count("duplicate") == 7

    verify_records(workspace, [record])


def test_directory_ownership_mismatch(
    workspace, record, monkeypatch
):
    real_fstat = os.fstat

    def wrong_owner(fd):
        info = real_fstat(fd)

        if stat.S_ISDIR(info.st_mode):
            return SimpleNamespace(
                st_mode=info.st_mode,
                st_uid=os.geteuid() + 1,
            )

        return info

    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", wrong_owner)

        with pytest.raises(
            ResponseSecurityError,
            match="Private metadata directory required",
        ):
            workspace.store.save(record)

    assert inventory(workspace) == {}


def test_file_ownership_mismatch(
    workspace, record, monkeypatch
):
    workspace.store.save(record)
    before = inventory(workspace)

    real_fstat = os.fstat

    def wrong_owner(fd):
        info = real_fstat(fd)

        if stat.S_ISREG(info.st_mode):
            return SimpleNamespace(
                st_mode=info.st_mode,
                st_uid=os.geteuid() + 1,
                st_nlink=info.st_nlink,
            )

        return info

    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", wrong_owner)

        with pytest.raises(
            ResponseSecurityError,
            match="Unsafe metadata file",
        ):
            workspace.store.load(record.evidence_id)

    assert inventory(workspace) == before


def test_metadata_descriptor_leaks(workspace, record):
    fd_directory = Path("/proc/self/fd")

    before = len(list(fd_directory.iterdir()))

    records = unique_records(record, 20)

    for item in records:
        workspace.store.save(item)

        assert workspace.store.load(
            item.evidence_id
        ) == item

        with pytest.raises(FileExistsError):
            workspace.store.save(item)

        with pytest.raises(FileNotFoundError):
            workspace.store.load(uuid4())

    after = len(list(fd_directory.iterdir()))

    assert after == before

    verify_records(workspace, records)


def test_staging_filename_collision(
    workspace, record, monkeypatch
):
    import app.core.evidence_metadata_store as module

    collision_id = uuid4()

    path = workspace.directory / (
        f".{collision_id.hex}.tmp"
    )

    path.write_bytes(b"Harmless existing staging file")
    path.chmod(0o600)

    before = inventory(workspace)

    with monkeypatch.context() as patch:
        patch.setattr(
            module, "uuid4", lambda: collision_id
        )

        with pytest.raises(FileExistsError):
            workspace.store.save(record)

    assert inventory(workspace) == before
