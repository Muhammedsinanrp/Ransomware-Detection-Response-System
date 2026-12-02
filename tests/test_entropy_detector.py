
from unittest.mock import patch

import pytest

from app.detectors.entropy_detector import EntropyDetector


@pytest.fixture
def sandbox(tmp_path):
    directory = tmp_path / "sandbox"
    directory.mkdir()
    return directory


@pytest.fixture
def detector(sandbox):
    return EntropyDetector(sandbox_path=sandbox)


def test_low_entropy(detector, sandbox):
    path = sandbox / "normal.txt"
    path.write_bytes(b"A" * 65536)

    result = detector.analyze(path)

    assert result["entropy"] == 0.0
    assert result["detected"] is False


def test_high_entropy(detector, sandbox):
    path = sandbox / "sample.bin"
    path.write_bytes(bytes(range(256)) * 256)

    result = detector.analyze(path)

    assert result["entropy"] == 8.0
    assert result["detected"] is True
    assert result["type"] == "high_entropy"
    assert result["simulation_mode"] is True


def test_empty_file(detector, sandbox):
    path = sandbox / "empty.txt"
    path.touch()

    result = detector.analyze(path)

    assert result["entropy"] == 0.0
    assert result["detected"] is False


def test_missing_file(detector, sandbox):
    assert detector.analyze(
        sandbox / "missing.txt"
    ) is None


def test_directory_ignored(detector, sandbox):
    assert detector.analyze(sandbox) is None


def test_outside_sandbox(detector, tmp_path):
    path = tmp_path / "outside.txt"
    path.write_text("Harmless test data")

    assert detector.analyze(path) is None


def test_symlink_outside_sandbox(
    detector, sandbox, tmp_path
):
    outside = tmp_path / "outside.txt"
    outside.write_text("Harmless test data")

    link = sandbox / "link.txt"
    link.symlink_to(outside)

    assert detector.analyze(link) is None


@pytest.mark.parametrize("threshold", [0, -1, 8.1])
def test_invalid_threshold(threshold):
    with pytest.raises(ValueError):
        EntropyDetector(threshold=threshold)


@pytest.mark.parametrize("sample_size", [0, -1])
def test_invalid_sample_size(sample_size):
    with pytest.raises(ValueError):
        EntropyDetector(sample_size=sample_size)


def test_read_error(detector, sandbox):
    path = sandbox / "sample.txt"
    path.write_text("Harmless test data")

    with patch(
        "app.detectors.entropy_detector.file_entropy",
        side_effect=PermissionError("Access denied"),
    ):
        assert detector.analyze(path) is None


def test_sample_size_limit(sandbox):
    path = sandbox / "sample.bin"
    path.write_bytes(
        b"A" * 1024 + bytes(range(256)) * 256
    )

    detector = EntropyDetector(
        sample_size=1024,
        sandbox_path=sandbox,
    )

    result = detector.analyze(path)

    assert result["entropy"] == 0.0
    assert result["detected"] is False
