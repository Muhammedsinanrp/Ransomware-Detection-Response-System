"""Security and regression tests for evidence deduplication."""

from pathlib import Path
from hashlib import sha256
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from threading import Barrier
import os
import stat

import pytest

from app.core.response_manager import (
    ResponseManager,
    ResponseSecurityError,
)


def checksum(path):
    return sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    sandbox = tmp_path / "data/sandbox"
    quarantine = tmp_path / "data/quarantine"

    sandbox.mkdir(parents=True, mode=0o700)
    quarantine.mkdir(mode=0o700)

    config = SimpleNamespace(
        app=SimpleNamespace(simulation_mode=True),
        storage=SimpleNamespace(
            quarantine="data/quarantine"
        ),
    )

    payload = b"Harmless RDRS deduplication test"
    sample = sandbox / "sample.txt"
    sample.write_bytes(payload)

    return SimpleNamespace(
        root=tmp_path,
        sandbox=sandbox,
        quarantine=quarantine,
        sample=sample,
        payload=payload,
        config=config,
        manager=ResponseManager(config),
    )


def preserve(env, path=None):
    return env.manager.preserve_evidence(
        env.sample if path is None else path,
        deduplicate=True,
    )


def inventory(directory):
    result = {}

    for path in directory.iterdir():
        info = path.lstat()

        result[path.name] = (
            info.st_mode,
            info.st_ino,
            info.st_size,
            info.st_nlink,
            checksum(path)
            if stat.S_ISREG(info.st_mode)
            else os.readlink(path)
            if stat.S_ISLNK(info.st_mode)
            else None,
        )

    return result


def reject_unchanged(env, operation, message):
    before = inventory(env.quarantine)
    source_before = checksum(env.sample)

    with pytest.raises(
        ResponseSecurityError,
        match=message,
    ):
        operation()

    assert inventory(env.quarantine) == before
    assert checksum(env.sample) == source_before


def test_first_content_addressed_copy(environment):
    env = environment
    result = preserve(env)
    digest = checksum(env.sample)

    assert result["action"] == "evidence_preserved"
    assert result["deduplicated"] is False
    assert result["sha256"] == digest
    assert result["evidence_name"] == f"{digest}.bin"
    assert result["size_bytes"] == len(env.payload)
    assert result["simulation_mode"] is True

    evidence = env.quarantine / result["evidence_name"]

    assert evidence.read_bytes() == env.payload
    assert stat.S_IMODE(evidence.stat().st_mode) == 0o600
    assert evidence.stat().st_nlink == 1
    assert evidence.stat().st_uid == os.geteuid()


def test_same_file_reuse(environment):
    env = environment

    first = preserve(env)
    before = inventory(env.quarantine)
    second = preserve(env)

    assert second["action"] == "evidence_reused"
    assert second["deduplicated"] is True
    assert first["evidence_name"] == second["evidence_name"]
    assert inventory(env.quarantine) == before
    assert len(before) == 1


def test_identical_content_different_paths(environment):
    env = environment

    other = env.sandbox / "other.txt"
    other.write_bytes(env.payload)

    first = preserve(env)
    second = preserve(env, other)

    assert first["evidence_name"] == second["evidence_name"]
    assert first["source_relative_path"] != (
        second["source_relative_path"]
    )
    assert second["deduplicated"] is True
    assert len(list(env.quarantine.iterdir())) == 1


def test_modified_content_separation(environment):
    env = environment

    first = preserve(env)

    env.sample.write_bytes(env.payload + b"modified")

    second = preserve(env)

    assert first["sha256"] != second["sha256"]
    assert second["deduplicated"] is False
    assert len(list(env.quarantine.iterdir())) == 2


def test_empty_file_reuse(environment):
    env = environment
    env.sample.write_bytes(b"")

    first = preserve(env)
    second = preserve(env)

    assert first["size_bytes"] == 0
    assert first["sha256"] == sha256(b"").hexdigest()
    assert second["deduplicated"] is True
    assert len(list(env.quarantine.iterdir())) == 1


def test_fresh_manager_reuse(environment):
    env = environment

    first = preserve(env)

    env.manager = ResponseManager(env.config)

    second = preserve(env)

    assert second["action"] == "evidence_reused"
    assert first["evidence_name"] == second["evidence_name"]


def test_legacy_copy_compatibility(environment):
    env = environment

    first = env.manager.preserve_evidence(env.sample)
    second = env.manager.preserve_evidence(env.sample)

    assert first["evidence_name"] != second["evidence_name"]
    assert "deduplicated" not in first
    assert "deduplicated" not in second
    assert len(list(env.quarantine.iterdir())) == 2


@pytest.mark.parametrize(
    "option", [None, 0, 1, "true", [], {}]
)
def test_invalid_deduplication_option(environment, option):
    env = environment

    reject_unchanged(
        env,
        lambda: env.manager.preserve_evidence(
            env.sample, deduplicate=option
        ),
        "Invalid deduplication option",
    )


@pytest.mark.parametrize(
    "tamper", ["same_size", "larger", "smaller"]
)
def test_tampered_evidence_rejected(environment, tamper):
    env = environment
    result = preserve(env)
    evidence = env.quarantine / result["evidence_name"]

    if tamper == "same_size":
        evidence.write_bytes(
            bytes([env.payload[0] ^ 1]) + env.payload[1:]
        )
    elif tamper == "larger":
        evidence.write_bytes(env.payload + b"extra")
    else:
        evidence.write_bytes(env.payload[:-1])

    reject_unchanged(
        env,
        lambda: preserve(env),
        "Unsafe existing evidence|Existing evidence integrity mismatch",
    )


@pytest.mark.parametrize(
    "mode", [0o644, 0o666, 0o777]
)
def test_unsafe_evidence_permissions(environment, mode):
    env = environment
    result = preserve(env)

    evidence = env.quarantine / result["evidence_name"]
    evidence.chmod(mode)

    reject_unchanged(
        env,
        lambda: preserve(env),
        "Unexpected quarantine entry",
    )


@pytest.mark.parametrize(
    "kind", ["symlink", "hardlink", "directory", "fifo"]
)
def test_unsafe_candidate_rejected(environment, kind):
    env = environment

    candidate = env.quarantine / (
        f"{checksum(env.sample)}.bin"
    )

    external = env.root / "external.bin"
    external.write_bytes(env.payload)
    external.chmod(0o600)

    if kind == "symlink":
        candidate.symlink_to(external)
    elif kind == "hardlink":
        os.link(external, candidate)
    elif kind == "directory":
        candidate.mkdir(mode=0o700)
    else:
        os.mkfifo(candidate, 0o600)

    reject_unchanged(
        env,
        lambda: preserve(env),
        "Unexpected quarantine entry",
    )

    assert external.read_bytes() == env.payload


def test_private_quarantine_required(environment):
    env = environment

    preserve(env)
    env.quarantine.chmod(0o755)

    try:
        reject_unchanged(
            env,
            lambda: preserve(env),
            "Private quarantine directory required",
        )
    finally:
        env.quarantine.chmod(0o700)


def test_duplicate_reuse_at_full_quota(environment, monkeypatch):
    env = environment

    preserve(env)
    before = inventory(env.quarantine)

    monkeypatch.setattr(
        env.manager,
        "MAX_STORAGE_BYTES",
        len(env.payload),
    )

    result = preserve(env)

    assert result["action"] == "evidence_reused"
    assert inventory(env.quarantine) == before


def test_new_content_rejected_at_full_quota(
    environment, monkeypatch
):
    env = environment

    preserve(env)

    monkeypatch.setattr(
        env.manager,
        "MAX_STORAGE_BYTES",
        len(env.payload),
    )

    other = env.sandbox / "other.txt"
    other.write_bytes(b"Different harmless content")

    reject_unchanged(
        env,
        lambda: preserve(env, other),
        "Quarantine storage limit exceeded",
    )


def test_free_space_enforced_on_reuse(
    environment, monkeypatch
):
    env = environment

    preserve(env)

    monkeypatch.setattr(
        os,
        "fstatvfs",
        lambda fd: SimpleNamespace(
            f_bavail=0,
            f_frsize=4096,
        ),
    )

    reject_unchanged(
        env,
        lambda: preserve(env),
        "Insufficient free disk space",
    )


def test_source_mutation_during_reuse(
    environment, monkeypatch
):
    env = environment

    preserve(env)
    before = inventory(env.quarantine)

    original = env.manager._verify_existing_evidence

    def mutate(*args, **kwargs):
        result = original(*args, **kwargs)
        env.sample.write_bytes(env.payload + b"changed")
        return result

    monkeypatch.setattr(
        env.manager,
        "_verify_existing_evidence",
        mutate,
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Source changed during evidence reuse",
    ):
        preserve(env)

    assert inventory(env.quarantine) == before


def test_publication_digest_mismatch(
    environment, monkeypatch
):
    env = environment

    monkeypatch.setattr(
        env.manager,
        "_digest_source_for_dedup",
        lambda *args: "a" * 64,
    )

    reject_unchanged(
        env,
        lambda: preserve(env),
        "Source digest changed before publication",
    )

    assert not list(env.quarantine.iterdir())


def test_concurrent_duplicate_prevention(environment):
    env = environment
    barrier = Barrier(8, timeout=30)

    def worker(_):
        barrier.wait()
        return preserve(env)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(8)))

    actions = Counter(
        result["action"] for result in results
    )

    assert actions == {
        "evidence_preserved": 1,
        "evidence_reused": 7,
    }

    assert len({
        result["evidence_name"]
        for result in results
    }) == 1

    assert len(list(env.quarantine.iterdir())) == 1

    assert all(
        result["sha256"] == checksum(env.sample)
        for result in results
    )

    assert env.sample.read_bytes() == env.payload
    assert not list(env.quarantine.glob(".*.tmp"))



# Additional security branch coverage.


def test_gap_invalid_evidence_identity(environment):
    env = environment

    with env.manager._open_directory(
        env.quarantine
    ) as fd:
        with pytest.raises(
            ResponseSecurityError,
            match="Invalid evidence identity",
        ):
            env.manager._verify_existing_evidence(
                fd,
                "invalid.bin",
                expected_size=-1,
                expected_digest="invalid",
            )


def test_gap_existing_evidence_growth(
    environment, monkeypatch
):
    env = environment
    preserve(env)

    evidence = next(env.quarantine.iterdir())
    before = inventory(env.quarantine)
    real_read = os.read
    triggered = False

    def injected_read(fd, size):
        nonlocal triggered

        data = real_read(fd, size)

        if (
            not triggered
            and data
            and os.fstat(fd).st_ino
            == evidence.stat().st_ino
            and os.fstat(fd).st_dev
            == evidence.stat().st_dev
        ):
            triggered = True
            return data + b"extra"

        return data

    monkeypatch.setattr(os, "read", injected_read)

    with pytest.raises(
        ResponseSecurityError,
        match="Existing evidence size mismatch",
    ):
        preserve(env)

    assert triggered
    assert inventory(env.quarantine) == before
    assert env.sample.read_bytes() == env.payload


def test_gap_existing_evidence_signature_change(
    environment, monkeypatch
):
    env = environment
    preserve(env)

    evidence = next(env.quarantine.iterdir())
    before = inventory(env.quarantine)
    real_read = os.read
    triggered = False

    def injected_read(fd, size):
        nonlocal triggered

        data = real_read(fd, size)

        if (
            not triggered
            and data
            and os.fstat(fd).st_ino
            == evidence.stat().st_ino
            and os.fstat(fd).st_dev
            == evidence.stat().st_dev
        ):
            triggered = True
            info = evidence.stat()

            os.utime(
                evidence,
                ns=(
                    info.st_atime_ns,
                    info.st_mtime_ns + 1000000000,
                ),
            )

        return data

    monkeypatch.setattr(os, "read", injected_read)

    with pytest.raises(
        ResponseSecurityError,
        match="Existing evidence changed",
    ):
        preserve(env)

    assert triggered
    assert inventory(env.quarantine) == before
    assert env.sample.read_bytes() == env.payload


def test_gap_source_size_limit(
    environment, monkeypatch
):
    env = environment

    monkeypatch.setattr(
        env.manager,
        "MAX_FILE_BYTES",
        len(env.payload) - 1,
    )

    reject_unchanged(
        env,
        lambda: preserve(env),
        "Source exceeds file size limit",
    )


def test_gap_source_growth_during_digest(
    environment, monkeypatch
):
    env = environment
    real_read = os.read
    triggered = False

    def injected_read(fd, size):
        nonlocal triggered

        data = real_read(fd, size)

        if (
            not triggered
            and data
            and os.fstat(fd).st_ino
            == env.sample.stat().st_ino
            and os.fstat(fd).st_dev
            == env.sample.stat().st_dev
        ):
            triggered = True
            return data + b"extra"

        return data

    monkeypatch.setattr(os, "read", injected_read)

    reject_unchanged(
        env,
        lambda: preserve(env),
        "Source grew during duplicate detection",
    )

    assert triggered


def test_gap_source_signature_change_during_digest(
    environment, monkeypatch
):
    env = environment
    real_read = os.read
    triggered = False

    def injected_read(fd, size):
        nonlocal triggered

        data = real_read(fd, size)

        if (
            not triggered
            and data
            and os.fstat(fd).st_ino
            == env.sample.stat().st_ino
            and os.fstat(fd).st_dev
            == env.sample.stat().st_dev
        ):
            triggered = True
            info = env.sample.stat()

            os.utime(
                env.sample,
                ns=(
                    info.st_atime_ns,
                    info.st_mtime_ns + 1000000000,
                ),
            )

        return data

    monkeypatch.setattr(os, "read", injected_read)

    reject_unchanged(
        env,
        lambda: preserve(env),
        "Source changed during duplicate detection",
    )

    assert triggered
