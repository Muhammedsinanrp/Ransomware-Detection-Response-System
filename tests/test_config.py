"""Strict configuration regression tests."""

from pathlib import Path

import pytest
import yaml

from pydantic import ValidationError

from app.core.config import (
    RDRSConfig,
    ThresholdSettings,
    load_config,
)

from app.detectors.cpu_detector import CPUDetector
from app.detectors.entropy_detector import EntropyDetector


@pytest.fixture
def raw_config():
    return yaml.safe_load(
        Path("config.yaml").read_text(
            encoding="utf-8"
        )
    )


INVALID_THRESHOLDS = [
    pytest.param(0, id="zero"),
    pytest.param(0.0, id="float-zero"),
    pytest.param(-1, id="negative-int"),
    pytest.param(-0.1, id="negative-float"),
    pytest.param(True, id="boolean-true"),
    pytest.param(False, id="boolean-false"),
    pytest.param("7.5", id="numeric-string"),
    pytest.param("invalid", id="invalid-string"),
    pytest.param(float("nan"), id="nan"),
    pytest.param(float("inf"), id="positive-infinity"),
    pytest.param(float("-inf"), id="negative-infinity"),
    pytest.param(None, id="none"),
]


@pytest.mark.parametrize(
    "field",
    ["high_entropy", "cpu_spike_percent"],
)
@pytest.mark.parametrize(
    "value", INVALID_THRESHOLDS
)
def test_invalid_numeric_threshold(
    raw_config, field, value
):
    thresholds = raw_config["thresholds"].copy()

    thresholds[field] = value

    with pytest.raises(ValidationError) as error:
        ThresholdSettings.model_validate(thresholds)

    assert any(
        item["loc"] == (field,)
        for item in error.value.errors()
    )


@pytest.mark.parametrize("field,value", [
    ("high_entropy", 8.0001),
    ("cpu_spike_percent", 100.0001),
])
def test_threshold_upper_limit(
    raw_config, field, value
):
    raw_config["thresholds"][field] = value

    with pytest.raises(ValidationError):
        RDRSConfig.model_validate(raw_config)


@pytest.mark.parametrize("field,value", [
    ("high_entropy", 1),
    ("high_entropy", 7.5),
    ("high_entropy", 8),
    ("high_entropy", 8.0),
    ("high_entropy", 0.0001),
    ("cpu_spike_percent", 1),
    ("cpu_spike_percent", 85.0),
    ("cpu_spike_percent", 100),
    ("cpu_spike_percent", 100.0),
    ("cpu_spike_percent", 0.0001),
])
def test_valid_numeric_threshold(
    raw_config, field, value
):
    raw_config["thresholds"][field] = value

    config = RDRSConfig.model_validate(raw_config)

    actual = getattr(config.thresholds, field)

    assert type(actual) is float
    assert actual == float(value)


@pytest.mark.parametrize("field,value", [
    ("high_entropy", True),
    ("high_entropy", "7.5"),
    ("high_entropy", 0),
    ("cpu_spike_percent", False),
    ("cpu_spike_percent", "85.0"),
    ("cpu_spike_percent", 0),
])
def test_invalid_full_configuration(
    raw_config, field, value
):
    raw_config["thresholds"][field] = value

    with pytest.raises(ValidationError) as error:
        RDRSConfig.model_validate(raw_config)

    assert any(
        item["loc"] == ("thresholds", field)
        for item in error.value.errors()
    )


@pytest.mark.parametrize("field,value", [
    ("high_entropy", True),
    ("high_entropy", "7.5"),
    ("high_entropy", 0),
    ("cpu_spike_percent", False),
    ("cpu_spike_percent", "85.0"),
    ("cpu_spike_percent", 0),
])
def test_invalid_yaml_threshold(
    raw_config, tmp_path, field, value
):
    raw_config["thresholds"][field] = value

    path = tmp_path / "invalid_threshold.yaml"

    path.write_text(
        yaml.safe_dump(raw_config),
        encoding="utf-8",
    )

    with pytest.raises(ValidationError) as error:
        load_config(path)

    assert any(
        item["loc"] == ("thresholds", field)
        for item in error.value.errors()
    )


@pytest.mark.parametrize("entropy,cpu", [
    (8, 100),
    (7.5, 85.0),
])
def test_valid_yaml_numeric_thresholds(
    raw_config, tmp_path, entropy, cpu
):
    raw_config["thresholds"]["high_entropy"] = entropy

    raw_config["thresholds"]["cpu_spike_percent"] = cpu

    path = tmp_path / "valid_thresholds.yaml"

    path.write_text(
        yaml.safe_dump(raw_config),
        encoding="utf-8",
    )

    config = load_config(path)

    assert config.app.simulation_mode is True
    assert config.thresholds.high_entropy == entropy
    assert config.thresholds.cpu_spike_percent == cpu

    assert type(config.thresholds.high_entropy) is float

    assert type(
        config.thresholds.cpu_spike_percent
    ) is float


@pytest.mark.parametrize("warning,critical", [
    (70, 70),
    (80, 70),
])
def test_invalid_severity_order(
    raw_config, warning, critical
):
    raw_config["severity"]["warning_min"] = warning

    raw_config["severity"]["critical_min"] = critical

    with pytest.raises(
        ValidationError,
        match="Warning threshold must be below critical",
    ):
        RDRSConfig.model_validate(raw_config)


@pytest.mark.parametrize("content", [
    "",
    "null",
    "[]",
    "- invalid",
    "123",
    "invalid",
])
def test_yaml_mapping_required(tmp_path, content):
    path = tmp_path / "invalid_mapping.yaml"

    path.write_text(
        content,
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="Configuration must be a YAML mapping",
    ):
        load_config(path)


def test_yaml_simulation_mode_required(
    raw_config, tmp_path
):
    raw_config["app"]["simulation_mode"] = False

    path = tmp_path / "disabled_simulation.yaml"

    path.write_text(
        yaml.safe_dump(raw_config),
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="Simulation mode must remain enabled",
    ):
        load_config(path)


@pytest.mark.parametrize("threshold", [
    1, 7.5, 8, 8.0, 0.0001,
])
def test_entropy_detector_threshold_compatibility(
    raw_config, tmp_path, threshold
):
    raw_config["thresholds"]["high_entropy"] = threshold

    config = RDRSConfig.model_validate(raw_config)

    detector = EntropyDetector(
        threshold=config.thresholds.high_entropy,
        sample_size=config.monitoring.entropy_sample_bytes,
        sandbox_path=tmp_path,
    )

    assert detector.threshold == float(threshold)


@pytest.mark.parametrize("threshold", [
    1, 85.0, 100, 100.0, 0.0001,
])
def test_cpu_detector_threshold_compatibility(
    raw_config, threshold
):
    raw_config["thresholds"]["cpu_spike_percent"] = threshold

    config = RDRSConfig.model_validate(raw_config)

    detector = CPUDetector(
        threshold=config.thresholds.cpu_spike_percent
    )

    assert detector.threshold == float(threshold)


def test_default_configuration():
    config = load_config()

    assert config.app.name == "RDRS"
    assert config.app.simulation_mode is True

    assert config.thresholds.high_entropy == 7.5
    assert config.thresholds.cpu_spike_percent == 85.0

    assert config.monitoring.window_seconds == 60

    assert config.severity.warning_min == 40
    assert config.severity.critical_min == 70
