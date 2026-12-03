from app.core.config import RDRSConfig


class ThreatScorer:
    """Calculate simulation-only weighted threat scores."""

    INDICATOR_GROUPS = {
        "rapid_modifications": "rapid_encryption",
        "mass_renames": "mass_rename",
        "mass_extension_changes": "mass_rename",
        "high_entropy": "high_entropy",
        "average_high_entropy": "high_entropy",
        "cpu_spike": "cpu_spike",
        "unknown_process": "unknown_process",
    }

    def __init__(self, config: RDRSConfig):
        if config.app.simulation_mode is not True:
            raise ValueError("Simulation mode must remain enabled")

        self.weights = config.weights.model_dump()
        self.warning_min = config.severity.warning_min
        self.critical_min = config.severity.critical_min

    def classify(self, score):
        """Classify a validated threat score."""

        if type(score) is not int or not 0 <= score <= 100:
            raise ValueError("Threat score must be between 0 and 100")

        if score >= self.critical_min:
            return "critical"

        if score >= self.warning_min:
            return "warning"

        return "low"

    def calculate(self, indicators):
        """Score a collection of independently validated indicators."""

        if isinstance(indicators, (str, bytes)):
            raise TypeError("Indicators must be a collection")

        groups = set()
        recognized = set()

        for indicator in indicators:
            if not isinstance(indicator, str):
                raise TypeError("Indicator must be a string")

            if indicator not in self.INDICATOR_GROUPS:
                raise ValueError(f"Unknown indicator: {indicator}")

            recognized.add(indicator)
            groups.add(self.INDICATOR_GROUPS[indicator])

        breakdown = {
            group: self.weights[group]
            for group in sorted(groups)
        }

        raw_score = sum(breakdown.values())
        score = min(100, raw_score)

        return {
            "threat_score": score,
            "raw_score": raw_score,
            "severity": self.classify(score),
            "indicators": sorted(recognized),
            "score_breakdown": breakdown,
            "simulation_mode": True,
        }
