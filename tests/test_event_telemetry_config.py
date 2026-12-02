"""Filesystem telemetry configuration validation."""

import pytest
import yaml
from pydantic import ValidationError

from app.core.config import (
    TelemetrySettings,
    RDRSConfig,
    load_config,
)


def test_default_event_retention():
    settings = TelemetrySettings()
    assert settings.file_event_max_records == 100000


@pytest.mark.parametrize("value", [
    0,
    -1,
    True,
    False,
    None,
    "100000",
    100.5,
    100.0,
    1000001,
    2**63,
    float("nan"),
    float("inf"),
    -float("inf"),
    [],
    {},
])
def test_invalid_event_retention(value):
    with pytest.raises(ValidationError):
        TelemetrySettings(
            file_event_max_records=value
        )


@pytest.mark.parametrize("value", [
    1, 100, 100000, 500000, 1000000,
])
def test_valid_event_retention(value):
    settings = TelemetrySettings(
        file_event_max_records=value
    )

    assert settings.file_event_max_records == value


def test_legacy_configuration():
    with open("config.yaml", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)

    raw.pop("telemetry", None)

    settings = RDRSConfig.model_validate(raw)

    assert settings.telemetry.file_event_max_records == 100000
    assert settings.telemetry.process_interval_seconds == 30
    assert settings.telemetry.process_max_records == 100000


def test_existing_telemetry_configuration():
    settings = TelemetrySettings(
        process_interval_seconds=60,
        process_max_records=50000,
    )

    assert settings.file_event_max_records == 100000
    assert settings.process_interval_seconds == 60
    assert settings.process_max_records == 50000


def test_independent_retention_limits():
    settings = TelemetrySettings(
        file_event_max_records=25000,
        process_max_records=75000,
        process_interval_seconds=45,
    )

    assert settings.file_event_max_records == 25000
    assert settings.process_max_records == 75000
    assert settings.process_interval_seconds == 45


def test_custom_yaml_configuration(tmp_path):
    with open("config.yaml", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)

    raw["telemetry"]["file_event_max_records"] = 25000

    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump(raw),
        encoding="utf-8",
    )

    settings = load_config(path)

    assert settings.telemetry.file_event_max_records == 25000


def test_project_configuration():
    settings = load_config()

    assert settings.telemetry.file_event_max_records == 100000
    assert settings.app.simulation_mode is True
