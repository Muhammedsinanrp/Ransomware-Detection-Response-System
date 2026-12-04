"""Tests for persistent execution suspension."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from app.core.execution_safety import (
    ExecutionSafety,
    ExecutionSafetyError,
)
from app.core.config import load_config


@pytest.fixture
def environment(tmp_path, monkeypatch):
    config = load_config()

    monkeypatch.chdir(tmp_path)

    for name in (
        "data",
        "data/sandbox",
        "data/quarantine",
    ):
        Path(name).mkdir(mode=0o700)

    from app.core.persistent_execution_identity import (
        PersistentExecutionIdentity,
    )
    import json
    import os

    baseline = {
        "version": 1,
        "root": str(Path.cwd().resolve()),
        "uid": os.geteuid(),
        "directories": {},
    }

    for name in PersistentExecutionIdentity.DIRECTORIES:
        info = Path(name).stat()
        baseline["directories"][name] = [
            info.st_dev,
            info.st_ino,
        ]

    payload = json.dumps(baseline).encode("utf-8")

    monkeypatch.setattr(
        PersistentExecutionIdentity,
        "_read_manifest",
        lambda: payload,
    )

    return config


def test_clear_environment(environment):
    safety = ExecutionSafety(environment)
    assert safety.require_clear() is True


def test_durable_reservation(environment):
    safety = ExecutionSafety(environment)

    assert safety.reserve() is True

    marker = Path("data") / safety.MARKER

    assert marker.is_file()
    assert marker.stat().st_mode & 0o777 == 0o600

    restarted = ExecutionSafety(environment)

    with pytest.raises(ExecutionSafetyError):
        restarted.require_clear()

    with pytest.raises(ExecutionSafetyError):
        restarted.reserve()

    assert marker.exists()
    assert not list(Path("data/quarantine").iterdir())


@pytest.mark.parametrize(
    "kind", ["empty", "symlink", "directory"]
)
def test_existing_marker_rejected(environment, kind):
    safety = ExecutionSafety(environment)
    marker = Path("data") / safety.MARKER

    if kind == "empty":
        marker.touch()
    elif kind == "symlink":
        marker.symlink_to("missing-target")
    else:
        marker.mkdir()

    with pytest.raises(ExecutionSafetyError):
        safety.require_clear()

    with pytest.raises(ExecutionSafetyError):
        safety.reserve()


@pytest.mark.parametrize("trial", range(10))
def test_exclusive_reservation(environment, trial):
    barrier = Barrier(2)

    def reserve():
        safety = ExecutionSafety(environment)
        barrier.wait(timeout=10)

        try:
            return safety.reserve()
        except ExecutionSafetyError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(reserve)
        second = pool.submit(reserve)

        results = [
            first.result(timeout=10),
            second.result(timeout=10),
        ]

    assert results.count(True) == 1
    assert results.count(False) == 1


def test_unsafe_directory_rejected(environment):
    safety = ExecutionSafety(environment)

    Path("data").chmod(0o777)

    try:
        with pytest.raises(ExecutionSafetyError):
            safety.reserve()
    finally:
        Path("data").chmod(0o700)


def test_failed_sync_retains_marker(environment, monkeypatch):
    import os

    safety = ExecutionSafety(environment)

    def reject(fd):
        raise OSError("Synthetic synchronization failure")

    monkeypatch.setattr(os, "fsync", reject)

    with pytest.raises(OSError):
        safety.reserve()

    assert (Path("data") / safety.MARKER).exists()

    with pytest.raises(ExecutionSafetyError):
        safety.require_clear()


def test_simulation_disabled_rejected(environment):
    environment.app.simulation_mode = False

    with pytest.raises(
        ExecutionSafetyError,
        match="Simulation mode required",
    ):
        ExecutionSafety(environment)


@pytest.mark.parametrize(
    "section, field, value",
    [
        ("app", "simulation_mode", False),
        ("storage", "database", "data/other.db"),
        ("storage", "quarantine", "data/other"),
        ("monitoring", "directories", ["data/other"]),
    ],
)
@pytest.mark.parametrize(
    "operation", ["require_clear", "reserve"]
)
def test_configuration_mutation_rejected(
    environment, section, field, value, operation
):
    safety = ExecutionSafety(environment)

    setattr(
        getattr(environment, section),
        field,
        value,
    )

    with pytest.raises(
        ExecutionSafetyError,
        match="Execution configuration changed",
    ):
        getattr(safety, operation)()

    assert not (Path("data") / safety.MARKER).exists()


@pytest.mark.parametrize(
    "operation", ["require_clear", "reserve"]
)
def test_changed_working_directory_rejected(
    environment, monkeypatch, operation
):
    safety = ExecutionSafety(environment)
    Path("other").mkdir()

    monkeypatch.chdir("other")

    with pytest.raises(
        ExecutionSafetyError,
        match="Execution configuration changed",
    ):
        getattr(safety, operation)()


def test_partial_write_retains_marker(
    environment, monkeypatch
):
    import os

    safety = ExecutionSafety(environment)
    original_write = os.write

    def partial_write(fd, payload):
        return original_write(fd, payload[:1])

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", partial_write)

        with pytest.raises(
            ExecutionSafetyError,
            match="Incomplete execution marker",
        ):
            safety.reserve()

    marker = Path("data") / safety.MARKER

    assert marker.exists()
    assert marker.stat().st_size == 1

    restarted = ExecutionSafety(environment)

    with pytest.raises(ExecutionSafetyError):
        restarted.require_clear()

    with pytest.raises(ExecutionSafetyError):
        restarted.reserve()


@pytest.mark.parametrize(
    "failure_at", [1, 2]
)
def test_independent_sync_failure_retains_marker(
    environment, monkeypatch, failure_at
):
    import os

    safety = ExecutionSafety(environment)
    original_sync = os.fsync
    calls = []

    def controlled_sync(fd):
        calls.append(fd)

        if len(calls) == failure_at:
            raise OSError("Synthetic fsync failure")

        return original_sync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", controlled_sync)

        with pytest.raises(
            OSError,
            match="Synthetic fsync failure",
        ):
            safety.reserve()

    assert len(calls) == failure_at
    assert (Path("data") / safety.MARKER).exists()

    restarted = ExecutionSafety(environment)

    with pytest.raises(ExecutionSafetyError):
        restarted.require_clear()

    with pytest.raises(ExecutionSafetyError):
        restarted.reserve()


@pytest.mark.parametrize(
    "directory",
    ["data", "data/sandbox", "data/quarantine"],
)
@pytest.mark.parametrize(
    "operation",
    ["require_clear", "reserve"],
)
def test_runtime_directory_replacement_rejected(
    environment, directory, operation
):
    safety = ExecutionSafety(environment)

    target = Path(directory)
    original = target.with_name(
        target.name + ".original"
    )

    target.rename(original)
    target.mkdir(mode=0o700)

    if directory == "data":
        (target / "sandbox").mkdir(mode=0o700)
        (target / "quarantine").mkdir(mode=0o700)

    with pytest.raises(
        ExecutionSafetyError,
        match="Execution directory identity changed",
    ):
        getattr(safety, operation)()

    assert not (
        Path("data") / safety.MARKER
    ).exists()


def test_missing_directory_identity_rejected(environment):
    safety = ExecutionSafety(environment)

    Path("data/quarantine").rename(
        "data/quarantine.original"
    )

    with pytest.raises(
        ExecutionSafetyError,
        match="Execution directory access failed",
    ):
        safety.require_clear()


def test_marker_retained_after_directory_identity_failure(
    environment, monkeypatch
):
    import os

    safety = ExecutionSafety(environment)
    original_sync = os.fsync
    calls = []

    def controlled_sync(fd):
        original_sync(fd)
        calls.append(fd)

        if len(calls) == 2:
            Path("data/quarantine").rename(
                "data/quarantine.original"
            )

            Path("data/quarantine").mkdir(
                mode=0o700
            )

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", controlled_sync)

        with pytest.raises(
            ExecutionSafetyError,
            match="Execution directory identity changed",
        ):
            safety.reserve()

    assert len(calls) == 2

    assert (
        Path("data") / safety.MARKER
    ).exists()

    restarted = ExecutionSafety(environment)

    with pytest.raises(
        ExecutionSafetyError,
        match="Persistent execution identity rejected",
    ):
        restarted.require_clear()


@pytest.mark.parametrize(
    "invalid_field",
    ["owner", "type"],
)
def test_invalid_directory_identity_rejected(
    environment, monkeypatch, invalid_field
):
    import os
    import stat
    from types import SimpleNamespace

    safety = ExecutionSafety(environment)

    with safety._manager._open_directory(
        safety._root / "data"
    ) as fd:
        info = os.fstat(fd)

        invalid = SimpleNamespace(
            st_mode=(
                stat.S_IFREG | 0o600
                if invalid_field == "type"
                else info.st_mode
            ),
            st_uid=(
                os.geteuid() + 1
                if invalid_field == "owner"
                else info.st_uid
            ),
            st_dev=info.st_dev,
            st_ino=info.st_ino,
        )

        with monkeypatch.context() as patch:
            patch.setattr(
                os, "fstat",
                lambda descriptor: invalid,
            )

            with pytest.raises(
                ExecutionSafetyError,
                match="Invalid execution directory identity",
            ):
                safety._identity(fd)


@pytest.mark.parametrize(
    "operation",
    ["require_clear", "reserve"],
)
def test_final_directory_identity_mismatch_rejected(
    environment, monkeypatch, operation
):
    safety = ExecutionSafety(environment)

    original_identity = safety._identity
    calls = []

    def controlled_identity(fd):
        identity = original_identity(fd)
        calls.append(identity)

        if len(calls) == 5:
            return (
                identity[0],
                identity[1] + 1,
            )

        return identity

    with monkeypatch.context() as patch:
        patch.setattr(
            safety,
            "_identity",
            controlled_identity,
        )

        with pytest.raises(
            ExecutionSafetyError,
            match="Execution state directory identity changed",
        ):
            getattr(safety, operation)()

    assert len(calls) == 5

    assert not (
        Path("data") / safety.MARKER
    ).exists()


@pytest.mark.parametrize(
    "operation", ["require_clear", "reserve"]
)
def test_missing_persistent_identity_blocks_operation(
    environment, monkeypatch, operation
):
    from app.core.persistent_execution_identity import (
        PersistentExecutionIdentity,
        PersistentIdentityError,
    )

    safety = ExecutionSafety(environment)

    def unavailable():
        raise PersistentIdentityError(
            "Trust anchor unavailable"
        )

    monkeypatch.setattr(
        PersistentExecutionIdentity,
        "_read_manifest",
        unavailable,
    )

    with pytest.raises(
        ExecutionSafetyError,
        match="Persistent execution identity rejected",
    ):
        getattr(safety, operation)()

    assert not (
        Path("data") / safety.MARKER
    ).exists()


@pytest.mark.parametrize(
    "operation", ["require_clear", "reserve"]
)
def test_corrupted_persistent_identity_blocks_operation(
    environment, monkeypatch, operation
):
    from app.core.persistent_execution_identity import (
        PersistentExecutionIdentity,
    )

    safety = ExecutionSafety(environment)

    monkeypatch.setattr(
        PersistentExecutionIdentity,
        "_read_manifest",
        lambda: b"{}",
    )

    with pytest.raises(
        ExecutionSafetyError,
        match="Persistent execution identity rejected",
    ):
        getattr(safety, operation)()

    assert not (
        Path("data") / safety.MARKER
    ).exists()


@pytest.mark.parametrize(
    "directory",
    ["data", "data/sandbox", "data/quarantine"],
)
@pytest.mark.parametrize(
    "operation", ["require_clear", "reserve"]
)
def test_restarted_operation_rejects_replacement(
    environment, directory, operation
):
    target = Path(directory)
    previous = target.with_name(
        target.name + ".original"
    )

    target.rename(previous)
    target.mkdir(mode=0o700)

    if directory == "data":
        (target / "sandbox").mkdir(mode=0o700)
        (target / "quarantine").mkdir(mode=0o700)

    restarted = ExecutionSafety(environment)

    with pytest.raises(
        ExecutionSafetyError,
        match="Persistent execution identity rejected",
    ):
        getattr(restarted, operation)()

    assert not (
        Path("data") / restarted.MARKER
    ).exists()


def test_manifest_failure_after_reservation_retains_marker(
    environment, monkeypatch
):
    from app.core.persistent_execution_identity import (
        PersistentExecutionIdentity,
        PersistentIdentityError,
    )

    safety = ExecutionSafety(environment)
    original_read = PersistentExecutionIdentity._read_manifest
    calls = []

    def controlled_read():
        calls.append(True)

        if len(calls) == 2:
            raise PersistentIdentityError(
                "Trust anchor unavailable"
            )

        return original_read()

    monkeypatch.setattr(
        PersistentExecutionIdentity,
        "_read_manifest",
        controlled_read,
    )

    with pytest.raises(
        ExecutionSafetyError,
        match="Persistent execution identity rejected",
    ):
        safety.reserve()

    assert len(calls) == 2
    assert (
        Path("data") / safety.MARKER
    ).is_file()



def _reservation_process(config, barrier, results):
    try:
        safety = ExecutionSafety(config)
        barrier.wait(timeout=10)

        try:
            safety.reserve()
        except ExecutionSafetyError as error:
            results.put(("rejected", str(error)))
        else:
            results.put(("reserved", ""))

    except BaseException as error:
        results.put(("error", repr(error)))


@pytest.mark.parametrize("workers", [2, 4, 8])
def test_cross_process_exclusive_reservation(environment, workers):
    import multiprocessing

    context = multiprocessing.get_context("fork")
    barrier = context.Barrier(workers)
    results = context.Queue()

    processes = [
        context.Process(
            target=_reservation_process,
            args=(environment, barrier, results),
        )
        for _ in range(workers)
    ]

    try:
        for process in processes:
            process.start()

        outcomes = [
            results.get(timeout=20)
            for _ in processes
        ]

        for process in processes:
            process.join(timeout=10)
            assert process.exitcode == 0

        assert sum(
            state == "reserved"
            for state, _ in outcomes
        ) == 1, outcomes

        rejected = [
            message
            for state, message in outcomes
            if state == "rejected"
        ]

        assert len(rejected) == workers - 1, outcomes

        assert all(
            "Unresolved execution requires review" in message
            for message in rejected
        ), outcomes

        restarted = ExecutionSafety(environment)

        with pytest.raises(
            ExecutionSafetyError,
            match="Unresolved execution requires review",
        ):
            restarted.require_clear()

        assert (
            Path("data") / restarted.MARKER
        ).is_file()

        assert not list(Path("data/quarantine").iterdir())

    finally:
        for process in processes:
            if process.pid is not None:
                if process.is_alive():
                    process.terminate()
                process.join(timeout=5)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=5)

        results.close()
        results.join_thread()


def _abrupt_reservation_process(config):
    import os

    safety = ExecutionSafety(config)
    safety.reserve()

    # Exit without normal Python cleanup.
    os._exit(73)


def test_abrupt_process_exit_retains_reservation(environment):
    import multiprocessing

    context = multiprocessing.get_context("fork")

    process = context.Process(
        target=_abrupt_reservation_process,
        args=(environment,),
    )

    try:
        process.start()
        process.join(timeout=15)

        assert process.exitcode == 73

        restarted = ExecutionSafety(environment)

        marker = Path("data") / restarted.MARKER

        assert marker.is_file()
        assert marker.stat().st_size > 0

        with pytest.raises(
            ExecutionSafetyError,
            match="Unresolved execution requires review",
        ):
            restarted.require_clear()

        with pytest.raises(
            ExecutionSafetyError,
            match="Unresolved execution requires review",
        ):
            restarted.reserve()

        assert marker.is_file()
        assert not list(Path("data/quarantine").iterdir())

    finally:
        if process.pid is not None:
            if process.is_alive():
                process.terminate()
            process.join(timeout=5)
            if process.is_alive():
                process.kill()
                process.join(timeout=5)
