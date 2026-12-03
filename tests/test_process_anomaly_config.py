"""Configuration regression tests for process anomaly detection."""

from copy import deepcopy

import pytest
import yaml
from pydantic import ValidationError

from app.core.config import RDRSConfig, load_config
from app.detectors.process_write_detector import ProcessWriteDetector


FIELDS = [
    (
        "thresholds",
        "disk_write_bytes_per_second",
        10485760,
        2**63 - 1,
    ),
    (
        "thresholds",
        "disk_write_consecutive_samples",
        2,
        100,
    ),
    (
        "monitoring",
        "process_tracking_max_processes",
        10000,
        1000000,
    ),
    (
        "monitoring",
        "process_tracking_max_sample_gap_seconds",
        60,
        3600,
    ),
]


@pytest.fixture
def raw_config():
    return load_config().model_dump()


@pytest.mark.parametrize("section,field,default,maximum", FIELDS)
def test_default_values(raw_config, section, field, default, maximum):
    assert raw_config[section][field] == default


@pytest.mark.parametrize("section,field,default,maximum", FIELDS)
@pytest.mark.parametrize("boundary", ["minimum", "default", "maximum"])
def test_valid_boundaries(
    raw_config, section, field, default, maximum, boundary
):
    values = {
        "minimum": 1,
        "default": default,
        "maximum": maximum,
    }

    value = values[boundary]
    raw_config[section][field] = value

    result = RDRSConfig.model_validate(raw_config).model_dump()

    assert result[section][field] == value
    assert type(result[section][field]) is int


@pytest.mark.parametrize("section,field,default,maximum", FIELDS)
@pytest.mark.parametrize("invalid", [
    True, False, None, 0, -1, 1.5, "10",
    float("inf"), float("-inf"), float("nan"),
])
def test_invalid_values(
    raw_config, section, field, default, maximum, invalid
):
    raw_config[section][field] = invalid

    with pytest.raises(ValidationError):
        RDRSConfig.model_validate(raw_config)


@pytest.mark.parametrize("section,field,default,maximum", FIELDS)
def test_upper_limit(raw_config, section, field, default, maximum):
    raw_config[section][field] = maximum + 1

    with pytest.raises(ValidationError):
        RDRSConfig.model_validate(raw_config)


@pytest.mark.parametrize("section,field,default,maximum", FIELDS)
def test_missing_field_default(
    raw_config, section, field, default, maximum
):
    del raw_config[section][field]

    result = RDRSConfig.model_validate(raw_config).model_dump()

    assert result[section][field] == default


def test_legacy_configuration(raw_config):
    legacy = deepcopy(raw_config)

    for section, field, default, maximum in FIELDS:
        del legacy[section][field]

    restored = RDRSConfig.model_validate(legacy).model_dump()

    assert restored == raw_config


def test_yaml_roundtrip(tmp_path, raw_config):
    raw_config["thresholds"]["disk_write_bytes_per_second"] = 2097152
    raw_config["thresholds"]["disk_write_consecutive_samples"] = 3

    raw_config["monitoring"]["process_tracking_max_processes"] = 500
    raw_config["monitoring"]["process_tracking_max_sample_gap_seconds"] = 30

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw_config))

    assert load_config(path).model_dump() == raw_config


def test_detector_configuration_propagation(raw_config):
    raw_config["thresholds"]["disk_write_bytes_per_second"] = 2097152
    raw_config["thresholds"]["disk_write_consecutive_samples"] = 4

    raw_config["monitoring"]["process_tracking_max_processes"] = 500
    raw_config["monitoring"]["process_tracking_max_sample_gap_seconds"] = 30

    config = RDRSConfig.model_validate(raw_config)

    detector = ProcessWriteDetector(
        threshold=config.thresholds.disk_write_bytes_per_second,
        consecutive_samples=config.thresholds.disk_write_consecutive_samples,
        max_processes=config.monitoring.process_tracking_max_processes,
        max_sample_gap=config.monitoring.process_tracking_max_sample_gap_seconds,
    )

    assert detector.threshold == 2097152
    assert detector.consecutive_samples == 4
    assert detector.tracker.max_processes == 500
    assert detector.tracker.max_sample_gap == 30


def test_existing_settings_preserved(raw_config):
    before = deepcopy(raw_config)

    raw_config["thresholds"]["disk_write_bytes_per_second"] = 1000

    restored = RDRSConfig.model_validate(raw_config).model_dump()

    assert restored["weights"] == before["weights"]
    assert restored["severity"] == before["severity"]
    assert restored["telemetry"] == before["telemetry"]
    assert restored["storage"] == before["storage"]
    assert restored["app"]["simulation_mode"] is True


def test_simulation_mode_cannot_be_disabled(tmp_path, raw_config):
    raw_config["app"]["simulation_mode"] = False

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw_config))

    with pytest.raises(ValueError, match="Simulation mode"):
        load_config(path)
