"""Regression tests for telemetry configuration."""

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from app.core.config import (
    TelemetrySettings,
    RDRSConfig,
    load_config,
)


def test_default_telemetry_settings():
    settings = TelemetrySettings()

    assert settings.process_interval_seconds == 30
    assert settings.process_max_records == 100000


def test_legacy_configuration():
    raw = yaml.safe_load(Path("config.yaml").read_text())
    raw.pop("telemetry", None)

    config = RDRSConfig.model_validate(raw)

    assert config.telemetry.process_interval_seconds == 30
    assert config.telemetry.process_max_records == 100000
    assert config.app.simulation_mode is True


@pytest.mark.parametrize("value", [
    0, -1, True, False, None, "30",
    30.5, 30.0, 3601, float("nan"), float("inf"),
])
def test_invalid_process_interval(value):
    with pytest.raises(ValidationError):
        TelemetrySettings(process_interval_seconds=value)


@pytest.mark.parametrize("value", [
    0, -1, True, False, None, "100000",
    100.5, 100.0, 1000001, 2**63,
    float("nan"), float("inf"),
])
def test_invalid_process_record_limit(value):
    with pytest.raises(ValidationError):
        TelemetrySettings(process_max_records=value)


@pytest.mark.parametrize("interval,limit", [
    (1, 1),
    (30, 100000),
    (3600, 1000000),
])
def test_valid_telemetry_boundaries(interval, limit):
    settings = TelemetrySettings(
        process_interval_seconds=interval,
        process_max_records=limit,
    )

    assert settings.process_interval_seconds == interval
    assert settings.process_max_records == limit


def test_yaml_telemetry_configuration(tmp_path):
    raw = yaml.safe_load(Path("config.yaml").read_text())

    raw["telemetry"] = {
        "process_interval_seconds": 60,
        "process_max_records": 50000,
    }

    config_path = tmp_path / "config.yaml"
    config_path.write_text(yaml.safe_dump(raw))

    config = load_config(config_path)

    assert config.telemetry.process_interval_seconds == 60
    assert config.telemetry.process_max_records == 50000
    assert config.app.simulation_mode is True


def test_project_telemetry_configuration():
    config = load_config()

    assert config.telemetry.process_interval_seconds == 30
    assert config.telemetry.process_max_records == 100000
    assert config.app.simulation_mode is True
