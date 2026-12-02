
from pathlib import Path

from app.core.entropy import file_entropy


class EntropyDetector:
    """Detect potentially suspicious high-entropy files."""

    def __init__(
        self,
        threshold=7.5,
        sample_size=65536,
        sandbox_path="data/sandbox",
    ):
        if not 0 < threshold <= 8:
            raise ValueError("Invalid entropy threshold")

        if sample_size <= 0:
            raise ValueError("Invalid sample size")

        self.threshold = threshold
        self.sample_size = sample_size
        self.sandbox_path = Path(sandbox_path).resolve()

    def analyze(self, file_path):
        """Perform read-only entropy analysis."""

        try:
            path = Path(file_path).resolve()

            if not path.is_relative_to(self.sandbox_path):
                return None

            if not path.is_file():
                return None

            entropy = file_entropy(
                path,
                sample_size=self.sample_size,
            )

            return {
                "type": "high_entropy",
                "file_path": str(path),
                "entropy": round(entropy, 4),
                "threshold": self.threshold,
                "detected": entropy >= self.threshold,
                "simulation_mode": True,
            }

        except (OSError, RuntimeError):
            return None
