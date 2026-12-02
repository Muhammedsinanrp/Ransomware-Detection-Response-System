
import math
from collections import Counter
from pathlib import Path


def calculate_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy of byte data.

    Returns:
        Entropy between 0.0 and 8.0 bits per byte.
    """
    if not data:
        return 0.0

    counts = Counter(data)
    total = len(data)

    entropy = -sum(
        (count / total) * math.log2(count / total)
        for count in counts.values()
    )

    return max(0.0, min(8.0, entropy))


def file_entropy(
    file_path: str | Path,
    sample_size: int = 65536,
) -> float:
    """
    Calculate entropy from a file sample.

    Args:
        file_path: File to analyze.
        sample_size: Maximum number of bytes to read.

    Returns:
        Shannon entropy in bits per byte.
    """
    if sample_size <= 0:
        raise ValueError(
            "Sample size must be greater than zero"
        )

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"File not found: {path}"
        )

    with path.open("rb") as file:
        data = file.read(sample_size)

    return calculate_entropy(data)
