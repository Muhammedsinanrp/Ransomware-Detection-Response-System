# Permanent structured evidence audit regression tests.

import json
import os
import subprocess
import sys

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

import app.core.evidence_audit as audit_module

from app.core.evidence_audit import EvidenceAuditLogger
from app.core.evidence_metadata import EvidenceMetadata
from app.core.evidence_metadata_store import EvidenceMetadataStore
from app.core.response_manager import ResponseSecurityError


PROJECT_ROOT = Path(audit_module.__file__).resolve().parents[2]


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
    audit = EvidenceAuditLogger(config)

    return SimpleNamespace(
        root=tmp_path,
        directory=directory,
        config=config,
        store=store,
        audit=audit,
    )


@pytest.fixture
def record():
    payload = b"Harmless evidence audit test"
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


@pytest.fixture
def captured_events(monkeypatch):
    events = []

    def capture(category, message):
        events.append((category, message))

    monkeypatch.setattr(
        audit_module, "log_event", capture
    )

    return events


def metadata_path(workspace, record):
    return workspace.directory / (
        f"{record.evidence_id.hex}.json"
    )


def expected_fingerprint(record):
    metadata = record.model_dump(mode="json")

    canonical = json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )

    return sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def test_structured_audit_event(
    workspace, record, captured_events
):
    workspace.store.save(record)

    event = workspace.audit.record_collection(record)

    assert isinstance(event, dict)
    assert event["event_type"] == "evidence_collection"
    assert event["audit_schema_version"] == 1
    assert type(event["audit_schema_version"]) is int
    assert event["simulation_mode"] is True
    assert len(captured_events) == 1


def test_complete_audit_metadata(
    workspace, record, captured_events
):
    workspace.store.save(record)

    event = workspace.audit.record_collection(record)

    metadata = record.model_dump(mode="json")

    assert set(event) == set(metadata) | {
        "event_type",
        "audit_schema_version",
        "metadata_sha256",
    }

    for field, value in metadata.items():
        assert event[field] == value


def test_canonical_metadata_fingerprint(
    workspace, record, captured_events
):
    workspace.store.save(record)

    event = workspace.audit.record_collection(record)

    assert event["metadata_sha256"] == (
        expected_fingerprint(record)
    )

    assert len(event["metadata_sha256"]) == 64


def test_audit_category(
    workspace, record, captured_events
):
    workspace.store.save(record)

    workspace.audit.record_collection(record)

    assert len(captured_events) == 1
    assert captured_events[0][0] == "audit"


def test_audit_json_roundtrip(
    workspace, record, captured_events
):
    workspace.store.save(record)

    event = workspace.audit.record_collection(record)

    category, message = captured_events[0]

    assert category == "audit"
    assert json.loads(message) == event

    assert message == json.dumps(
        event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def test_audit_single_line_json(
    workspace, record, captured_events
):
    changed = record.model_copy(
        update={
            "source_relative_path":
                "data/sandbox/Unicode_\u00e9_\u6587.txt",
        }
    )

    workspace.store.save(changed)

    event = workspace.audit.record_collection(changed)

    message = captured_events[0][1]

    assert message.isascii()
    assert len(message.splitlines()) == 1
    assert json.loads(message) == event

    assert event["source_relative_path"] == (
        changed.source_relative_path
    )


def test_evidence_preservation_audit(
    workspace, record, captured_events
):
    workspace.store.save(record)

    event = workspace.audit.record_collection(record)

    assert event["action"] == "evidence_preserved"
    assert event["evidence_name"] == record.evidence_name
    assert event["sha256"] == record.sha256
    assert event["size_bytes"] == record.size_bytes


def test_evidence_reuse_audit(
    workspace, record, captured_events
):
    workspace.store.save(record)

    reused = record.model_copy(
        update={
            "evidence_id": uuid4(),
            "incident_id": 2,
            "source_relative_path":
                "data/sandbox/another.txt",
            "action": "evidence_reused",
        }
    )

    workspace.store.save(reused)

    first = workspace.audit.record_collection(record)
    second = workspace.audit.record_collection(reused)

    assert first["action"] == "evidence_preserved"
    assert second["action"] == "evidence_reused"
    assert first["sha256"] == second["sha256"]
    assert first["evidence_id"] != second["evidence_id"]
    assert first["incident_id"] != second["incident_id"]

    assert first["metadata_sha256"] != (
        second["metadata_sha256"]
    )

    assert len(captured_events) == 2
    assert len(list(workspace.directory.iterdir())) == 2


def test_optional_incident_audit(
    workspace, record, captured_events
):
    changed = record.model_copy(
        update={"incident_id": None}
    )

    workspace.store.save(changed)

    event = workspace.audit.record_collection(changed)

    assert event["incident_id"] is None


def test_empty_evidence_audit(
    workspace, record, captured_events
):
    digest = sha256(b"").hexdigest()

    changed = record.model_copy(
        update={
            "size_bytes": 0,
            "sha256": digest,
            "evidence_name": f"{digest}.bin",
        }
    )

    workspace.store.save(changed)

    event = workspace.audit.record_collection(changed)

    assert event["size_bytes"] == 0
    assert event["sha256"] == digest


def test_metadata_unchanged_after_audit(
    workspace, record, captured_events
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)

    before = path.read_bytes()
    before_stat = path.stat()

    workspace.audit.record_collection(record)

    after_stat = path.stat()

    assert path.read_bytes() == before
    assert before_stat.st_ino == after_stat.st_ino
    assert before_stat.st_mode == after_stat.st_mode
    assert before_stat.st_mtime_ns == after_stat.st_mtime_ns

    assert workspace.store.load(record.evidence_id) == record


def test_fresh_audit_logger(
    workspace, record, captured_events
):
    workspace.store.save(record)

    fresh = EvidenceAuditLogger(workspace.config)

    event = fresh.record_collection(record)

    assert event["evidence_id"] == str(record.evidence_id)
    assert len(captured_events) == 1


def test_repeat_submission_current_behavior(
    workspace, record, captured_events
):
    workspace.store.save(record)

    first = workspace.audit.record_collection(record)
    second = workspace.audit.record_collection(record)

    assert first == second
    assert len(captured_events) == 2
    assert captured_events[0] == captured_events[1]


def test_actual_isolated_audit_logging(
    workspace, record
):
    workspace.store.save(record)

    script = "\n".join([
        "import sys",
        "from pathlib import Path",
        "from types import SimpleNamespace",
        "from app.core.evidence_metadata import EvidenceMetadata",
        "from app.core.evidence_audit import EvidenceAuditLogger",
        "from app.core.logging_config import setup_logging",
        "config = SimpleNamespace(app=SimpleNamespace(simulation_mode=True))",
        "record = EvidenceMetadata.model_validate_json(Path(sys.argv[1]).read_bytes())",
        "logger = setup_logging(Path.cwd() / \"logs\")",
        "try:",
        "    audit = EvidenceAuditLogger(config)",
        "    audit.record_collection(record)",
        "    logger.complete()",
        "finally:",
        "    logger.remove()",
    ])

    compile(script, "<isolated-audit-subprocess>", "exec")

    environment = os.environ.copy()

    environment["PYTHONPATH"] = str(PROJECT_ROOT)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            script,
            str(metadata_path(workspace, record)),
        ],
        cwd=workspace.root,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0, result.stderr

    log_directory = workspace.root / "logs"

    lines = (
        log_directory / "audit.log"
    ).read_text().splitlines()

    assert len(lines) == 1

    message = lines[0].split(" - ", 1)[1]
    event = json.loads(message)

    assert event["event_type"] == "evidence_collection"
    assert event["evidence_id"] == str(record.evidence_id)

    assert event["metadata_sha256"] == (
        expected_fingerprint(record)
    )

    for category in [
        "system", "events", "alerts", "errors"
    ]:
        assert (
            log_directory / f"{category}.log"
        ).read_bytes() == b""

    assert workspace.store.load(record.evidence_id) == record


# Security regression tests.

from pydantic import ValidationError


@pytest.mark.parametrize(
    "value", [False, 1, "true", None]
)
def test_audit_constructor_simulation_required(value):
    config = SimpleNamespace(
        app=SimpleNamespace(simulation_mode=value)
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Simulation mode required",
    ):
        EvidenceAuditLogger(config)


@pytest.mark.parametrize(
    "value", [False, 1, "true", None]
)
def test_audit_runtime_simulation_required(
    workspace, record, captured_events, value
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    workspace.config.app.simulation_mode = value

    with pytest.raises(
        ResponseSecurityError,
        match="Simulation mode required",
    ):
        workspace.audit.record_collection(record)

    assert captured_events == []
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "value", [None, {}, "invalid", 1]
)
def test_audit_invalid_record_type(
    workspace, captured_events, value
):
    with pytest.raises(
        ResponseSecurityError,
        match="Validated metadata required",
    ):
        workspace.audit.record_collection(value)

    assert captured_events == []
    assert not list(workspace.directory.iterdir())


def test_audit_missing_metadata(
    workspace, record, captured_events
):
    with pytest.raises(FileNotFoundError):
        workspace.audit.record_collection(record)

    assert captured_events == []
    assert not list(workspace.directory.iterdir())


@pytest.mark.parametrize(
    "changes",
    [
        {"simulation_mode": False},
        {"incident_id": -1},
        {"source_relative_path": "data/outside/sample.txt"},
        {"source_relative_path": "data/sandbox/bad\nname.txt"},
    ],
)
def test_audit_invalid_metadata_model(
    workspace, record, captured_events, changes
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    invalid = record.model_copy(update=changes)

    with pytest.raises(ValidationError):
        workspace.audit.record_collection(invalid)

    assert captured_events == []
    assert path.read_bytes() == before


def test_audit_caller_metadata_mismatch(
    workspace, record, captured_events
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    changed = record.model_copy(
        update={"incident_id": 999}
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Persisted metadata mismatch",
    ):
        workspace.audit.record_collection(changed)

    assert captured_events == []
    assert path.read_bytes() == before
    assert workspace.store.load(record.evidence_id) == record


def test_audit_persisted_metadata_mismatch(
    workspace, record, captured_events
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)

    changed = record.model_copy(
        update={"incident_id": 999}
    )

    path.write_text(changed.model_dump_json())

    before = path.read_bytes()

    with pytest.raises(
        ResponseSecurityError,
        match="Persisted metadata mismatch",
    ):
        workspace.audit.record_collection(record)

    assert captured_events == []
    assert path.read_bytes() == before


def test_audit_corrupt_persisted_json(
    workspace, record, captured_events
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    path.write_bytes(b"{invalid json")

    with pytest.raises(ValidationError):
        workspace.audit.record_collection(record)

    assert captured_events == []
    assert path.read_bytes() == b"{invalid json"


def test_audit_unsafe_metadata_permissions(
    workspace, record, captured_events
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    path.chmod(0o644)

    try:
        with pytest.raises(ResponseSecurityError):
            workspace.audit.record_collection(record)
    finally:
        path.chmod(0o600)

    assert captured_events == []
    assert path.read_bytes() == before


def test_audit_unsafe_directory_permissions(
    workspace, record, captured_events
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    workspace.directory.chmod(0o755)

    try:
        with pytest.raises(ResponseSecurityError):
            workspace.audit.record_collection(record)
    finally:
        workspace.directory.chmod(0o700)

    assert captured_events == []
    assert path.read_bytes() == before


def test_audit_metadata_symlink(
    workspace, record, captured_events
):
    outside = workspace.root / "outside.json"

    outside.write_text(record.model_dump_json())
    outside.chmod(0o600)

    before = outside.read_bytes()

    path = metadata_path(workspace, record)
    path.symlink_to(outside)

    with pytest.raises(OSError):
        workspace.audit.record_collection(record)

    assert captured_events == []
    assert outside.read_bytes() == before
    assert path.is_symlink()


def test_audit_metadata_hardlink(
    workspace, record, captured_events
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    alias = workspace.root / "alias.json"

    before = path.read_bytes()

    os.link(path, alias)

    try:
        with pytest.raises(ResponseSecurityError):
            workspace.audit.record_collection(record)

        assert captured_events == []
        assert path.read_bytes() == before
        assert alias.read_bytes() == before
    finally:
        alias.unlink()

    assert workspace.store.load(record.evidence_id) == record


def test_audit_recovery_after_rejection(
    workspace, record, captured_events
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    invalid = record.model_copy(
        update={"incident_id": 999}
    )

    with pytest.raises(ResponseSecurityError):
        workspace.audit.record_collection(invalid)

    assert captured_events == []

    event = workspace.audit.record_collection(record)

    assert event["incident_id"] == record.incident_id
    assert len(captured_events) == 1
    assert path.read_bytes() == before
    assert list(workspace.directory.iterdir()) == [path]


# Failure injection and recovery regression tests.

import errno


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("Injected audit failure"),
        OSError(errno.ENOSPC, "Injected disk full"),
        PermissionError(errno.EACCES, "Injected access denied"),
        OSError(errno.EIO, "Injected I/O failure"),
    ],
)
def test_audit_logging_failure(
    workspace, record, monkeypatch, error
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()
    calls = []

    def fail(category, message):
        calls.append((category, message))
        raise error

    monkeypatch.setattr(
        audit_module, "log_event", fail
    )

    with pytest.raises(type(error)) as caught:
        workspace.audit.record_collection(record)

    assert caught.value is error
    assert len(calls) == 1
    assert calls[0][0] == "audit"

    assert path.read_bytes() == before
    assert workspace.store.load(record.evidence_id) == record
    assert list(workspace.directory.iterdir()) == [path]


def test_audit_metadata_load_failure(
    workspace, record, captured_events, monkeypatch
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    error = OSError(
        errno.EIO, "Injected metadata read failure"
    )

    def fail(evidence_id):
        assert evidence_id == record.evidence_id
        raise error

    monkeypatch.setattr(
        workspace.audit.store, "load", fail
    )

    with pytest.raises(OSError) as caught:
        workspace.audit.record_collection(record)

    assert caught.value is error
    assert captured_events == []
    assert path.read_bytes() == before


@pytest.mark.parametrize("failure_call", [1, 2])
def test_audit_serialization_failure(
    workspace, record, captured_events,
    monkeypatch, failure_call
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    original_dumps = audit_module.json.dumps
    calls = []
    error = TypeError("Injected serialization failure")

    def fail(*args, **kwargs):
        calls.append(1)

        if len(calls) == failure_call:
            raise error

        return original_dumps(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(
            audit_module.json, "dumps", fail
        )

        with pytest.raises(TypeError) as caught:
            workspace.audit.record_collection(record)

        assert caught.value is error

    assert len(calls) == failure_call
    assert captured_events == []
    assert path.read_bytes() == before

    assert workspace.store.load(record.evidence_id) == record


def test_audit_repeated_failures(
    workspace, record, monkeypatch
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()
    calls = []

    def fail(category, message):
        calls.append(category)
        raise OSError(errno.ENOSPC, "Injected disk full")

    monkeypatch.setattr(
        audit_module, "log_event", fail
    )

    for index in range(20):
        with pytest.raises(OSError) as caught:
            workspace.audit.record_collection(record)

        assert caught.value.errno == errno.ENOSPC
        assert path.read_bytes() == before

    assert calls == ["audit"] * 20
    assert list(workspace.directory.iterdir()) == [path]

    assert workspace.store.load(record.evidence_id) == record


def test_audit_recovery_after_logging_failure(
    workspace, record, captured_events, monkeypatch
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    def fail(category, message):
        raise RuntimeError("Injected temporary failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            audit_module, "log_event", fail
        )

        with pytest.raises(
            RuntimeError,
            match="Injected temporary failure",
        ):
            workspace.audit.record_collection(record)

    assert captured_events == []

    event = workspace.audit.record_collection(record)

    assert len(captured_events) == 1
    assert captured_events[0][0] == "audit"
    assert json.loads(captured_events[0][1]) == event

    assert event["metadata_sha256"] == (
        expected_fingerprint(record)
    )

    assert path.read_bytes() == before
    assert workspace.store.load(record.evidence_id) == record


def test_audit_failure_descriptor_safety(
    workspace, record, captured_events, monkeypatch
):
    workspace.store.save(record)

    path = metadata_path(workspace, record)
    before = path.read_bytes()

    def descriptor_count():
        return len(os.listdir("/proc/self/fd"))

    def fail(category, message):
        raise OSError(errno.EIO, "Injected audit failure")

    workspace.audit.record_collection(record)
    captured_events.clear()

    initial = descriptor_count()

    with monkeypatch.context() as patch:
        patch.setattr(
            audit_module, "log_event", fail
        )

        for index in range(20):
            with pytest.raises(OSError):
                workspace.audit.record_collection(record)

    for index in range(20):
        workspace.audit.record_collection(record)

    final = descriptor_count()

    assert final == initial
    assert len(captured_events) == 20
    assert path.read_bytes() == before
    assert list(workspace.directory.iterdir()) == [path]

    assert workspace.store.load(record.evidence_id) == record


# Concurrent audit submission and resource safety tests.

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Lock


@pytest.fixture
def thread_safe_events(monkeypatch):
    events = []
    lock = Lock()

    def capture(category, message):
        with lock:
            events.append((category, message))

    monkeypatch.setattr(
        audit_module, "log_event", capture
    )

    return events


def audit_records(workspace, record, count):
    records = []

    for index in range(count):
        item = record.model_copy(
            update={
                "evidence_id": uuid4(),
                "incident_id": index + 1,
                "source_relative_path":
                    f"data/sandbox/sample_{index}.txt",
            }
        )

        workspace.store.save(item)
        records.append(item)

    return records


def audit_metadata_snapshot(workspace, records):
    return {
        item.evidence_id:
            metadata_path(workspace, item).read_bytes()
        for item in records
    }


def verify_audit_metadata(workspace, records, before):
    for item in records:
        assert (
            metadata_path(workspace, item).read_bytes()
            == before[item.evidence_id]
        )

        assert workspace.store.load(
            item.evidence_id
        ) == item

    assert len(
        list(workspace.directory.iterdir())
    ) == len(records)


def test_audit_concurrent_unique_records(
    workspace, record, thread_safe_events
):
    records = audit_records(workspace, record, 16)
    before = audit_metadata_snapshot(workspace, records)

    barrier = Barrier(8)

    def submit(item):
        barrier.wait(timeout=10)
        return workspace.audit.record_collection(item)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(submit, item)
            for item in records
        ]

        results = [
            future.result(timeout=20)
            for future in futures
        ]

    assert len(results) == 16
    assert len(thread_safe_events) == 16

    expected_ids = {
        str(item.evidence_id)
        for item in records
    }

    assert {
        event["evidence_id"]
        for event in results
    } == expected_ids

    assert Counter(
        json.loads(message)["evidence_id"]
        for category, message in thread_safe_events
    ) == Counter(expected_ids)

    assert all(
        category == "audit"
        for category, message in thread_safe_events
    )

    by_id = {
        str(item.evidence_id): item
        for item in records
    }

    for event in results:
        item = by_id[event["evidence_id"]]

        assert event["incident_id"] == item.incident_id

        assert event["metadata_sha256"] == (
            expected_fingerprint(item)
        )

    verify_audit_metadata(workspace, records, before)


def test_audit_concurrent_repeat_submission(
    workspace, record, thread_safe_events
):
    workspace.store.save(record)

    before = audit_metadata_snapshot(
        workspace, [record]
    )

    barrier = Barrier(8)

    def submit():
        barrier.wait(timeout=10)
        return workspace.audit.record_collection(record)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(submit)
            for index in range(8)
        ]

        results = [
            future.result(timeout=20)
            for future in futures
        ]

    assert len(results) == 8
    assert len(thread_safe_events) == 8

    assert all(
        event == results[0]
        for event in results
    )

    assert all(
        category == "audit"
        and json.loads(message) == results[0]
        for category, message in thread_safe_events
    )

    verify_audit_metadata(
        workspace, [record], before
    )


def test_audit_concurrent_fresh_loggers(
    workspace, record, thread_safe_events
):
    records = audit_records(workspace, record, 8)
    before = audit_metadata_snapshot(workspace, records)

    barrier = Barrier(8)

    def submit(item):
        fresh = EvidenceAuditLogger(workspace.config)
        barrier.wait(timeout=10)
        return fresh.record_collection(item)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(submit, item)
            for item in records
        ]

        results = [
            future.result(timeout=20)
            for future in futures
        ]

    assert len(thread_safe_events) == 8

    for item, event in zip(records, results):
        assert event["evidence_id"] == str(item.evidence_id)

        assert event["metadata_sha256"] == (
            expected_fingerprint(item)
        )

    verify_audit_metadata(workspace, records, before)


def test_audit_concurrent_valid_invalid_records(
    workspace, record, thread_safe_events
):
    records = audit_records(workspace, record, 8)
    before = audit_metadata_snapshot(workspace, records)

    barrier = Barrier(8)

    def submit(item, invalid):
        barrier.wait(timeout=10)

        if invalid:
            changed = item.model_copy(
                update={"incident_id": 999}
            )

            with pytest.raises(
                ResponseSecurityError,
                match="Persisted metadata mismatch",
            ):
                workspace.audit.record_collection(changed)

            return "rejected"

        workspace.audit.record_collection(item)
        return "accepted"

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(submit, item, index % 2 == 1)
            for index, item in enumerate(records)
        ]

        results = [
            future.result(timeout=20)
            for future in futures
        ]

    assert Counter(results) == {
        "accepted": 4,
        "rejected": 4,
    }

    assert len(thread_safe_events) == 4

    assert {
        json.loads(message)["evidence_id"]
        for category, message in thread_safe_events
    } == {
        str(item.evidence_id)
        for item in records[::2]
    }

    verify_audit_metadata(workspace, records, before)


def test_audit_concurrent_descriptor_safety(
    workspace, record, thread_safe_events
):
    records = audit_records(workspace, record, 8)
    before = audit_metadata_snapshot(workspace, records)

    initial = len(os.listdir("/proc/self/fd"))

    barrier = Barrier(8)

    def submit(item):
        barrier.wait(timeout=10)

        for index in range(10):
            workspace.audit.record_collection(item)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(submit, item)
            for item in records
        ]

        for future in futures:
            future.result(timeout=30)

    final = len(os.listdir("/proc/self/fd"))

    assert final == initial
    assert len(thread_safe_events) == 80

    assert Counter(
        json.loads(message)["evidence_id"]
        for category, message in thread_safe_events
    ) == Counter({
        str(item.evidence_id): 10
        for item in records
    })

    verify_audit_metadata(workspace, records, before)


def test_audit_actual_concurrent_logging(
    workspace, record
):
    records = audit_records(workspace, record, 16)
    before = audit_metadata_snapshot(workspace, records)

    script = "\n".join([
        "import os",
        "from pathlib import Path",
        "from types import SimpleNamespace",
        "from concurrent.futures import ThreadPoolExecutor",
        "from threading import Barrier",
        "from app.core.evidence_metadata import EvidenceMetadata",
        "from app.core.evidence_audit import EvidenceAuditLogger",
        "from app.core.logging_config import setup_logging",
        "config = SimpleNamespace(app=SimpleNamespace(simulation_mode=True))",
        "records = [EvidenceMetadata.model_validate_json(p.read_bytes()) for p in sorted(Path(\"data/evidence_metadata\").glob(\"*.json\"))]",
        "assert len(records) == 16",
        "logger = setup_logging(\"logs\")",
        "audit = EvidenceAuditLogger(config)",
        "barrier = Barrier(8)",
        "def submit(item):",
        "    barrier.wait(timeout=10)",
        "    return audit.record_collection(item)",
        "try:",
        "    initial = len(os.listdir(\"/proc/self/fd\"))",
        "    with ThreadPoolExecutor(max_workers=8) as pool:",
        "        futures = [pool.submit(submit, item) for item in records + [records[0]] * 8]",
        "        results = [f.result(timeout=20) for f in futures]",
        "    logger.complete()",
        "    assert len(results) == 24",
        "    assert len(os.listdir(\"/proc/self/fd\")) == initial",
        "finally:",
        "    logger.remove()",
    ])

    compile(script, "<concurrent-audit>", "exec")

    environment = os.environ.copy()

    environment["PYTHONPATH"] = str(PROJECT_ROOT)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=workspace.root,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, result.stderr

    log_directory = workspace.root / "logs"

    lines = (
        log_directory / "audit.log"
    ).read_text().splitlines()

    assert len(lines) == 24

    events = [
        json.loads(line.split(" - ", 1)[1])
        for line in lines
    ]

    ordered = sorted(
        records,
        key=lambda item: item.evidence_id.hex,
    )

    expected = Counter(
        str(item.evidence_id)
        for item in records
    )

    expected[str(ordered[0].evidence_id)] += 8

    assert Counter(
        event["evidence_id"]
        for event in events
    ) == expected

    by_id = {
        str(item.evidence_id): item
        for item in records
    }

    for event in events:
        item = by_id[event["evidence_id"]]

        assert event["event_type"] == "evidence_collection"
        assert event["simulation_mode"] is True
        assert event["incident_id"] == item.incident_id

        assert event["metadata_sha256"] == (
            expected_fingerprint(item)
        )

    for category in [
        "system", "events", "alerts", "errors"
    ]:
        assert (
            log_directory / f"{category}.log"
        ).read_bytes() == b""

    verify_audit_metadata(workspace, records, before)
