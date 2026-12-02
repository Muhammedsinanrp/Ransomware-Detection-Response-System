"""Unit tests for safe RDRS initialization."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import app.main as main_module


@pytest.fixture
def startup_environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    config = SimpleNamespace(
        app=SimpleNamespace(
            name="RDRS",
            version="1.0",
            simulation_mode=True,
        ),
        monitoring=SimpleNamespace(
            directories=["data/sandbox"],
        ),
        storage=SimpleNamespace(
            logs=str(tmp_path / "logs"),
        ),
    )

    loader = MagicMock(return_value=config)
    setup = MagicMock()
    logger = MagicMock()

    monkeypatch.setattr(
        main_module, "load_config", loader
    )
    monkeypatch.setattr(
        main_module, "setup_logging", setup
    )
    monkeypatch.setattr(
        main_module, "log_event", logger
    )

    return SimpleNamespace(
        config=config,
        loader=loader,
        setup=setup,
        logger=logger,
        root=tmp_path,
    )


def test_main_successful_initialization(
    startup_environment, capsys
):
    env = startup_environment

    main_module.main()

    env.loader.assert_called_once_with()
    env.setup.assert_called_once_with(
        env.config.storage.logs
    )

    assert (env.root / "data/sandbox").is_dir()

    output = capsys.readouterr().out

    assert "Version: 1.0" in output
    assert "Simulation Mode: ENABLED" in output
    assert "Configuration: Loaded" in output
    assert "Logging: Initialized" in output
    assert "Status: INITIALIZED" in output


def test_main_initialization_logging(
    startup_environment
):
    env = startup_environment

    main_module.main()

    env.logger.assert_any_call(
        "system", "Starting RDRS v1.0"
    )

    env.logger.assert_any_call(
        "system", "Simulation mode enabled."
    )

    env.logger.assert_any_call(
        "system",
        "Monitoring directory prepared: "
        + str(env.root / "data/sandbox"),
    )

    env.logger.assert_any_call(
        "audit", "RDRS initialization completed."
    )


@pytest.mark.parametrize(
    "simulation_mode", [False, None, 1, "true"]
)
def test_main_rejects_invalid_simulation_mode(
    startup_environment, simulation_mode, capsys
):
    env = startup_environment
    env.config.app.simulation_mode = simulation_mode

    with pytest.raises(
        RuntimeError,
        match="RDRS requires simulation mode",
    ):
        main_module.main()

    env.setup.assert_not_called()
    env.logger.assert_not_called()

    assert not (env.root / "data").exists()
    assert capsys.readouterr().out == ""


def test_main_rejects_outside_sandbox(
    startup_environment
):
    env = startup_environment

    outside = env.root / "outside"

    env.config.monitoring.directories = [
        str(outside)
    ]

    with pytest.raises(
        ValueError,
        match="Monitoring outside the sandbox",
    ):
        main_module.main()

    env.setup.assert_not_called()
    env.logger.assert_not_called()

    assert not outside.exists()


def test_main_rejects_path_traversal(
    startup_environment
):
    env = startup_environment

    env.config.monitoring.directories = [
        "data/sandbox/../../outside"
    ]

    with pytest.raises(ValueError):
        main_module.main()

    env.setup.assert_not_called()
    env.logger.assert_not_called()

    assert not (env.root / "outside").exists()
    assert not (env.root / "data").exists()


def test_main_validates_all_paths_before_creation(
    startup_environment
):
    env = startup_environment

    env.config.monitoring.directories = [
        "data/sandbox/valid",
        "outside",
    ]

    with pytest.raises(ValueError):
        main_module.main()

    env.setup.assert_not_called()
    env.logger.assert_not_called()

    assert not (env.root / "data").exists()
    assert not (env.root / "outside").exists()


def test_main_rejects_symlink_escape(
    startup_environment
):
    env = startup_environment

    sandbox = env.root / "data/sandbox"
    outside = env.root / "outside"

    sandbox.mkdir(parents=True)
    outside.mkdir()

    (sandbox / "escape").symlink_to(
        outside, target_is_directory=True
    )

    env.config.monitoring.directories = [
        "data/sandbox/escape/new_directory"
    ]

    with pytest.raises(ValueError):
        main_module.main()

    env.setup.assert_not_called()
    env.logger.assert_not_called()

    assert not (outside / "new_directory").exists()


def test_main_multiple_sandbox_directories(
    startup_environment
):
    env = startup_environment

    env.config.monitoring.directories = [
        "data/sandbox/first",
        "data/sandbox/second/nested",
    ]

    main_module.main()

    for directory in env.config.monitoring.directories:
        assert Path(directory).is_dir()

    env.setup.assert_called_once()


def test_main_repeated_initialization(
    startup_environment
):
    env = startup_environment

    main_module.main()
    main_module.main()

    assert (env.root / "data/sandbox").is_dir()
    assert env.setup.call_count == 2


def test_main_configuration_failure(
    startup_environment
):
    env = startup_environment

    env.loader.side_effect = ValueError(
        "Injected configuration failure"
    )

    with pytest.raises(
        ValueError,
        match="Injected configuration failure",
    ):
        main_module.main()

    env.setup.assert_not_called()
    env.logger.assert_not_called()

    assert not (env.root / "data").exists()


def test_main_logging_initialization_failure(
    startup_environment, capsys
):
    env = startup_environment

    env.setup.side_effect = OSError(
        "Injected logging failure"
    )

    with pytest.raises(
        OSError,
        match="Injected logging failure",
    ):
        main_module.main()

    env.logger.assert_not_called()

    assert not (env.root / "data").exists()
    assert capsys.readouterr().out == ""


def test_main_directory_creation_failure(
    startup_environment, monkeypatch, capsys
):
    env = startup_environment

    def fail_mkdir(self, *args, **kwargs):
        raise PermissionError(
            "Injected directory creation failure"
        )

    monkeypatch.setattr(
        Path, "mkdir", fail_mkdir
    )

    with pytest.raises(
        PermissionError,
        match="Injected directory creation failure",
    ):
        main_module.main()

    env.setup.assert_called_once()

    assert not any(
        call.args[0] == "audit"
        for call in env.logger.call_args_list
    )

    assert "Status: INITIALIZED" not in (
        capsys.readouterr().out
    )
