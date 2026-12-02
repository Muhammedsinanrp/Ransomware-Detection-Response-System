
import os

import pytest

from app.core.entropy import (
    calculate_entropy,
    file_entropy,
)


def test_empty_data():
    assert calculate_entropy(b"") == 0.0


def test_repeated_bytes():
    assert calculate_entropy(b"A" * 1000) == 0.0


def test_mixed_bytes():
    assert calculate_entropy(
        b"AB" * 1000
    ) == pytest.approx(1.0)


def test_random_bytes():
    data = os.urandom(65536)
    assert calculate_entropy(data) > 7.9


def test_entropy_bounds():
    data = os.urandom(4096)
    entropy = calculate_entropy(data)
    assert 0.0 <= entropy <= 8.0


def test_file_entropy(tmp_path):
    test_file = tmp_path / "sample.txt"
    test_file.write_bytes(b"A" * 1000)

    assert file_entropy(test_file) == 0.0


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        file_entropy(tmp_path / "missing.txt")


def test_invalid_sample_size(tmp_path):
    with pytest.raises(ValueError):
        file_entropy(tmp_path / "sample.txt", 0)


def test_file_sampling(tmp_path):
    test_file = tmp_path / "sample.bin"
    test_file.write_bytes(
        b"A" * 100 + os.urandom(1000)
    )

    assert file_entropy(test_file, 100) == 0.0
