
from pathlib import Path

from app.core.config import load_config
from app.core.logging_config import setup_logging, log_event


def main():
    """Initialize the RDRS application."""

    config = load_config()

    if config.app.simulation_mode is not True:
        raise RuntimeError(
            "RDRS requires simulation mode."
        )

    sandbox_root = Path("data/sandbox").resolve()
    monitoring_paths = []

    for directory in config.monitoring.directories:
        path = Path(directory).resolve()

        if not path.is_relative_to(sandbox_root):
            raise ValueError(
                f"Monitoring outside the sandbox is not allowed: {path}"
            )

        monitoring_paths.append(path)

    setup_logging(config.storage.logs)

    log_event(
        "system",
        f"Starting {config.app.name} v{config.app.version}"
    )

    log_event(
        "system",
        "Simulation mode enabled."
    )

    for path in monitoring_paths:
        path.mkdir(parents=True, exist_ok=True)

        log_event(
            "system",
            f"Monitoring directory prepared: {path}"
        )

    log_event(
        "audit",
        "RDRS initialization completed."
    )

    print("\n====================================")
    print(" RDRS - Ransomware Detection System")
    print("====================================")
    print(f"Version: {config.app.version}")
    print("Simulation Mode: ENABLED")
    print("Configuration: Loaded")
    print("Logging: Initialized")
    print("Status: INITIALIZED")
    print("====================================\n")


if __name__ == "__main__":
    main()
