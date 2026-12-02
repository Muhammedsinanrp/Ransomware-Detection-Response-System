"""Tests for alert and threat score retention configuration."""

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from app.core.config import TelemetrySettings, load_config


FIELDS = (
    "alert_max_records",
    "threat_score_max_records",
)


@pytest.mark.parametrize("field", FIELDS)
def test_default_retention(field):
    settings = TelemetrySettings()
    assert getattr(settings, field) == 100000


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [
    1, 100, 50000, 100000, 1000000,
])
def test_valid_retention(field, value):
    settings = TelemetrySettings(**{field: value})
    assert getattr(settings, field) == value


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [
    0,
    -1,
    1000001,
    True,
    False,
    "100",
    "",
    1.0,
    1.5,
    None,
    [],
    {},
    float("inf"),
    float("-inf"),
    float("nan"),
])
def test_invalid_retention(field, value):
    with pytest.raises(ValidationError):
        TelemetrySettings(**{field: value})


def test_independent_retention_limits():
    settings = TelemetrySettings(
        alert_max_records=1000,
        threat_score_max_records=2000,
        file_event_max_records=3000,
        process_max_records=4000,
        process_interval_seconds=60,
    )

    assert settings.alert_max_records == 1000
    assert settings.threat_score_max_records == 2000
    assert settings.file_event_max_records == 3000
    assert settings.process_max_records == 4000
    assert settings.process_interval_seconds == 60


def test_legacy_configuration_without_telemetry(tmp_path):
    raw = yaml.safe_load(
        Path("config.yaml").read_text()
    )
    raw.pop("telemetry", None)

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw))

    config = load_config(path)

    assert config.telemetry.alert_max_records == 100000
    assert config.telemetry.threat_score_max_records == 100000
    assert config.app.simulation_mode is True


def test_existing_telemetry_configuration(tmp_path):
    raw = yaml.safe_load(
        Path("config.yaml").read_text()
    )

    raw["telemetry"] = {
        "file_event_max_records": 25000,
        "process_max_records": 50000,
        "process_interval_seconds": 45,
    }

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw))

    config = load_config(path)

    assert config.telemetry.alert_max_records == 100000
    assert config.telemetry.threat_score_max_records == 100000
    assert config.telemetry.file_event_max_records == 25000
    assert config.telemetry.process_max_records == 50000
    assert config.telemetry.process_interval_seconds == 45


def test_custom_yaml_retention(tmp_path):
    raw = yaml.safe_load(
        Path("config.yaml").read_text()
    )

    raw["telemetry"]["alert_max_records"] = 1234
    raw["telemetry"]["threat_score_max_records"] = 5678

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw))

    config = load_config(path)

    assert config.telemetry.alert_max_records == 1234
    assert config.telemetry.threat_score_max_records == 5678


@pytest.mark.parametrize("field", FIELDS)
def test_invalid_yaml_retention(tmp_path, field):
    raw = yaml.safe_load(
        Path("config.yaml").read_text()
    )

    raw["telemetry"][field] = True

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw))

    with pytest.raises(ValidationError):
        load_config(path)


def test_project_retention_configuration():
    config = load_config()

    assert config.telemetry.alert_max_records == 100000
    assert config.telemetry.threat_score_max_records == 100000
    assert config.app.simulation_mode is True
