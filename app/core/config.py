
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, model_validator


class AppSettings(BaseModel):
    name: str
    version: str
    simulation_mode: bool = True


class MonitoringSettings(BaseModel):
    directories: list[str] = Field(min_length=1)
    recursive: bool
    entropy_sample_bytes: int = Field(gt=0)
    window_seconds: int = Field(
        strict=True, ge=1, le=86400
    )

    behavior_max_records: int = Field(
        default=10000,
        strict=True,
        ge=1,
        le=1000000,
    )

    behavior_notification_seconds: int = Field(
        default=30,
        strict=True,
        ge=1,
        le=3600,
    )

    entropy_max_files: int = Field(
        default=10000,
        strict=True,
        ge=1,
        le=1000000,
    )

    entropy_min_files: int = Field(
        default=5,
        strict=True,
        ge=1,
        le=1000000,
    )

    process_tracking_max_processes: int = Field(
        default=10000,
        strict=True,
        ge=1,
        le=1000000,
    )

    process_tracking_max_sample_gap_seconds: int = Field(
        default=60,
        strict=True,
        ge=1,
        le=3600,
    )



    @model_validator(mode="after")
    def validate_entropy_capacity(self):
        if self.entropy_min_files > self.entropy_max_files:
            raise ValueError(
                "Minimum entropy files must not exceed capacity"
            )
        return self


class ThresholdSettings(BaseModel):
    rapid_modifications: int = Field(gt=0)
    mass_renames: int = Field(gt=0)
    extension_changes: int = Field(gt=0)
    high_entropy: float = Field(strict=True, gt=0, le=8)

    average_entropy: float = Field(
        default=7.5,
        strict=True,
        gt=0,
        le=8,
        allow_inf_nan=False,
    )
    cpu_spike_percent: float = Field(strict=True, gt=0, le=100)

    disk_write_bytes_per_second: int = Field(
        default=10485760,
        strict=True,
        ge=1,
        le=2**63 - 1,
    )

    disk_write_consecutive_samples: int = Field(
        default=2,
        strict=True,
        ge=1,
        le=100,
    )




class WeightSettings(BaseModel):
    rapid_encryption: int = Field(ge=0, le=100)
    mass_rename: int = Field(ge=0, le=100)
    high_entropy: int = Field(ge=0, le=100)
    cpu_spike: int = Field(ge=0, le=100)
    unknown_process: int = Field(ge=0, le=100)


class SeveritySettings(BaseModel):
    warning_min: int = Field(ge=0, le=100)
    critical_min: int = Field(ge=0, le=100)

    @model_validator(mode="after")
    def validate_severity(self):
        if self.warning_min >= self.critical_min:
            raise ValueError(
                "Warning threshold must be below critical"
            )
        return self


class StorageSettings(BaseModel):
    database: str
    quarantine: str
    logs: str


class TelemetrySettings(BaseModel):
    """Bounded monitoring telemetry configuration."""

    alert_max_records: int = Field(
        default=100000,
        strict=True,
        ge=1,
        le=1000000,
    )

    threat_score_max_records: int = Field(
        default=100000,
        strict=True,
        ge=1,
        le=1000000,
    )

    receipt_max_records: int = Field(
        default=100000,
        strict=True,
        ge=1,
        le=1000000,
    )

    file_event_max_records: int = Field(
        default=100000,
        strict=True,
        ge=1,
        le=1000000,
    )

    entropy_assessment_interval_seconds: int = Field(default=5, strict=True, ge=1, le=3600)
    process_interval_seconds: int = Field(
        default=30,
        strict=True,
        ge=1,
        le=3600,
    )
    process_max_records: int = Field(
        default=100000,
        strict=True,
        ge=1,
        le=1000000,
    )


class RDRSConfig(BaseModel):
    app: AppSettings
    monitoring: MonitoringSettings
    thresholds: ThresholdSettings
    weights: WeightSettings
    severity: SeveritySettings
    storage: StorageSettings
    telemetry: TelemetrySettings = Field(
        default_factory=TelemetrySettings
    )


def load_config(
    path: str | Path = "config.yaml",
) -> RDRSConfig:
    """Load and validate RDRS YAML configuration."""

    config_path = Path(path)

    with config_path.open("r", encoding="utf-8") as file:
        raw = yaml.safe_load(file)

    if not isinstance(raw, dict):
        raise ValueError(
            "Configuration must be a YAML mapping"
        )

    config = RDRSConfig.model_validate(raw)

    if not config.app.simulation_mode:
        raise ValueError(
            "Simulation mode must remain enabled"
        )

    return config
