"""Independent SHA256 integrity tests for RDRS."""

from hashlib import sha256
from types import SimpleNamespace
import os
import shutil
import stat
import subprocess

import pytest

from app.core.response_manager import ResponseManager


@pytest.fixture
def integrity_environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    sandbox = tmp_path / "data/sandbox"
    quarantine = tmp_path / "data/quarantine"

    sandbox.mkdir(parents=True, mode=0o700)
    quarantine.mkdir(mode=0o700)
    quarantine.chmod(0o700)

    config = SimpleNamespace(
        app=SimpleNamespace(simulation_mode=True),
        storage=SimpleNamespace(
            quarantine="data/quarantine"
        ),
    )

    utility = shutil.which("sha256sum")

    assert utility is not None, (
        "Independent SHA256 utility required"
    )

    return SimpleNamespace(
        sandbox=sandbox,
        quarantine=quarantine,
        manager=ResponseManager(config),
        utility=utility,
    )


def independent_digest(environment, path):
    output = subprocess.check_output(
        [environment.utility, "--", str(path)],
        text=True,
        timeout=30,
    )

    digest = output.split()[0]

    assert len(digest) == 64
    assert all(
        char in "0123456789abcdef"
        for char in digest
    )

    return digest


def python_digest(path):
    with path.open("rb") as handle:
        from hashlib import file_digest

        return file_digest(
            handle, "sha256"
        ).hexdigest()


def verify_evidence(environment, source):
    before = source.stat()

    expected = independent_digest(
        environment, source
    )

    result = environment.manager.preserve_evidence(
        source
    )

    evidence = (
        environment.quarantine
        / result["evidence_name"]
    )

    assert result["action"] == "evidence_preserved"
    assert result["simulation_mode"] is True
    assert result["size_bytes"] == before.st_size

    assert (
        expected
        == result["sha256"]
        == python_digest(source)
        == python_digest(evidence)
        == independent_digest(environment, evidence)
    )

    after = source.stat()

    assert before.st_dev == after.st_dev
    assert before.st_ino == after.st_ino
    assert before.st_size == after.st_size
    assert before.st_mode == after.st_mode
    assert before.st_mtime_ns == after.st_mtime_ns
    assert before.st_ctime_ns == after.st_ctime_ns

    info = evidence.lstat()

    assert stat.S_ISREG(info.st_mode)
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_uid == os.geteuid()
    assert info.st_nlink == 1
    assert info.st_size == before.st_size

    assert list(
        environment.quarantine.iterdir()
    ) == [evidence]

    return evidence, expected


@pytest.mark.parametrize(
    "payload,expected",
    [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb924"
            "27ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad",
        ),
    ],
    ids=["empty", "abc"],
)
def test_sha256_known_answer(
    integrity_environment, payload, expected
):
    environment = integrity_environment

    source = environment.sandbox / "vector.txt"
    source.write_bytes(payload)

    assert sha256(payload).hexdigest() == expected

    assert independent_digest(
        environment, source
    ) == expected

    evidence, digest = verify_evidence(
        environment, source
    )

    assert digest == expected
    assert evidence.read_bytes() == payload


@pytest.mark.parametrize(
    "sample",
    [
        "empty",
        "abc",
        "single_byte",
        "chunk_minus_one",
        "exact_chunk",
        "chunk_plus_one",
        "multi_chunk",
        "binary_data",
    ],
)
def test_independent_evidence_integrity(
    integrity_environment, sample
):
    environment = integrity_environment

    chunk = environment.manager.COPY_CHUNK_BYTES

    samples = {
        "empty": b"",
        "abc": b"abc",
        "single_byte": b"A",
        "chunk_minus_one": b"A" * (chunk - 1),
        "exact_chunk": b"B" * chunk,
        "chunk_plus_one": b"C" * (chunk + 1),
        "multi_chunk": bytes(range(256)) * 1024,
        "binary_data": bytes(range(256)) * 4096,
    }

    payload = samples[sample]

    source = environment.sandbox / "sample.bin"
    source.write_bytes(payload)

    evidence, digest = verify_evidence(
        environment, source
    )

    assert digest == sha256(payload).hexdigest()
    assert source.read_bytes() == payload
    assert evidence.read_bytes() == payload


def test_maximum_file_size_integrity(
    integrity_environment
):
    environment = integrity_environment
    manager = environment.manager

    maximum = manager.MAX_FILE_BYTES

    assert maximum == 25 * 1024**2

    available = shutil.disk_usage(
        environment.sandbox
    ).free

    assert available >= (
        manager.MIN_FREE_BYTES
        + maximum * 2
        + 64 * 1024**2
    ), "Insufficient space for maximum-size test"

    source = environment.sandbox / "maximum.bin"

    block = bytes(range(256)) * 4096

    remaining = maximum

    with source.open("wb") as handle:
        while remaining:
            size = min(remaining, len(block))

            handle.write(block[:size])

            remaining -= size

    assert source.stat().st_size == maximum

    evidence, digest = verify_evidence(
        environment, source
    )

    assert evidence.stat().st_size == maximum

    assert independent_digest(
        environment, evidence
    ) == digest


def test_post_copy_tamper_hash_comparison(
    integrity_environment
):
    environment = integrity_environment

    payload = bytes(range(256)) * 4096

    source = environment.sandbox / "tamper.bin"
    source.write_bytes(payload)

    evidence, trusted_digest = verify_evidence(
        environment, source
    )

    before_size = evidence.stat().st_size

    try:
        with evidence.open("r+b") as handle:
            original = handle.read(1)

            handle.seek(0)

            handle.write(
                bytes([original[0] ^ 1])
            )

        assert evidence.stat().st_size == before_size

        modified_digest = independent_digest(
            environment, evidence
        )

        assert modified_digest != trusted_digest

        assert python_digest(
            evidence
        ) == modified_digest

        assert independent_digest(
            environment, source
        ) == trusted_digest

    finally:
        evidence.write_bytes(payload)

    assert independent_digest(
        environment, evidence
    ) == trusted_digest

    assert source.read_bytes() == payload
