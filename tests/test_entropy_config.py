"""Strict rolling entropy configuration tests."""

from pathlib import Path

import pytest
import yaml

from pydantic import ValidationError

from app.core.config import (
    RDRSConfig,
    load_config,
)


@pytest.fixture
def raw():
    return yaml.safe_load(
        Path("config.yaml").read_text()
    )


def test_project_defaults():
    config = load_config()

    assert config.monitoring.window_seconds == 60
    assert config.monitoring.entropy_max_files == 10000
    assert config.monitoring.entropy_min_files == 5
    assert config.thresholds.average_entropy == 7.5
    assert config.thresholds.high_entropy == 7.5
    assert config.app.simulation_mode is True


def test_legacy_defaults(raw):
    raw["monitoring"].pop("entropy_max_files")
    raw["monitoring"].pop("entropy_min_files")
    raw["thresholds"].pop("average_entropy")

    config = RDRSConfig.model_validate(raw)

    assert config.monitoring.entropy_max_files == 10000
    assert config.monitoring.entropy_min_files == 5
    assert config.thresholds.average_entropy == 7.5


@pytest.mark.parametrize("field", [
    "entropy_max_files",
    "entropy_min_files",
])
@pytest.mark.parametrize("value", [
    0, -1, 1000001, True, False,
    "100", "", 1.0, 1.5, None,
    [], {}, float("nan"), float("inf"),
])
def test_invalid_file_limits(raw, field, value):
    raw["monitoring"][field] = value

    with pytest.raises(ValidationError) as error:
        RDRSConfig.model_validate(raw)

    assert any(
        item["loc"] == ("monitoring", field)
        for item in error.value.errors()
    )


@pytest.mark.parametrize("value", [
    0, -1, 86401, True, False,
    "60", 60.0, 1.5, None, [],
    float("nan"), float("inf"),
])
def test_invalid_window(raw, value):
    raw["monitoring"]["window_seconds"] = value

    with pytest.raises(ValidationError):
        RDRSConfig.model_validate(raw)


@pytest.mark.parametrize("value", [
    1, 5, 60, 3600, 86400,
])
def test_valid_window(raw, value):
    raw["monitoring"]["window_seconds"] = value

    config = RDRSConfig.model_validate(raw)

    assert config.monitoring.window_seconds == value


@pytest.mark.parametrize("minimum,maximum", [
    (1, 1),
    (1, 10000),
    (5, 10000),
    (100, 100),
    (1000000, 1000000),
])
def test_valid_capacity_relationship(
    raw, minimum, maximum
):
    raw["monitoring"]["entropy_min_files"] = minimum
    raw["monitoring"]["entropy_max_files"] = maximum

    config = RDRSConfig.model_validate(raw)

    assert config.monitoring.entropy_min_files == minimum
    assert config.monitoring.entropy_max_files == maximum


@pytest.mark.parametrize("minimum,maximum", [
    (2, 1),
    (5, 3),
    (10001, 10000),
    (1000000, 999999),
])
def test_invalid_capacity_relationship(
    raw, minimum, maximum
):
    raw["monitoring"]["entropy_min_files"] = minimum
    raw["monitoring"]["entropy_max_files"] = maximum

    with pytest.raises(
        ValidationError,
        match="Minimum entropy files must not exceed capacity",
    ):
        RDRSConfig.model_validate(raw)


@pytest.mark.parametrize("value", [
    0, -1, -0.1, 8.0001,
    True, False, "7.5", "",
    None, [], {},
    float("nan"), float("inf"), float("-inf"),
])
def test_invalid_average_entropy(raw, value):
    raw["thresholds"]["average_entropy"] = value

    with pytest.raises(ValidationError) as error:
        RDRSConfig.model_validate(raw)

    assert any(
        item["loc"] == ("thresholds", "average_entropy")
        for item in error.value.errors()
    )


@pytest.mark.parametrize("value", [
    0.0001, 1, 5.5, 7.5, 8, 8.0,
])
def test_valid_average_entropy(raw, value):
    raw["thresholds"]["average_entropy"] = value

    config = RDRSConfig.model_validate(raw)

    assert config.thresholds.average_entropy == float(value)
    assert type(config.thresholds.average_entropy) is float


def test_independent_thresholds(raw):
    raw["thresholds"]["high_entropy"] = 7.8
    raw["thresholds"]["average_entropy"] = 6.5

    config = RDRSConfig.model_validate(raw)

    assert config.thresholds.high_entropy == 7.8
    assert config.thresholds.average_entropy == 6.5
    assert config.weights.high_entropy == 25


def test_custom_yaml_configuration(raw, tmp_path):
    raw["monitoring"]["window_seconds"] = 120
    raw["monitoring"]["entropy_max_files"] = 500
    raw["monitoring"]["entropy_min_files"] = 10
    raw["thresholds"]["average_entropy"] = 7.2

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw))

    config = load_config(path)

    assert config.monitoring.window_seconds == 120
    assert config.monitoring.entropy_max_files == 500
    assert config.monitoring.entropy_min_files == 10
    assert config.thresholds.average_entropy == 7.2
    assert config.app.simulation_mode is True


def test_invalid_yaml_configuration(raw, tmp_path):
    raw["monitoring"]["entropy_max_files"] = 2
    raw["monitoring"]["entropy_min_files"] = 5

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw))

    with pytest.raises(ValidationError):
        load_config(path)


def test_configuration_roundtrip(raw):
    config = RDRSConfig.model_validate(raw)

    restored = RDRSConfig.model_validate(
        config.model_dump()
    )

    assert restored == config
