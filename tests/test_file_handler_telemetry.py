"""Filesystem handler telemetry integration tests."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import select
from watchdog.events import (
    FileCreatedEvent,
    FileModifiedEvent,
    FileDeletedEvent,
    FileMovedEvent,
    DirCreatedEvent,
)

from app.core.config import load_config
from app.core.file_monitor import RDRSFileHandler
from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.models import FileEvent
from app.detectors.event_analyzer import EventAnalyzer
from app.detectors.entropy_detector import EntropyDetector


@pytest.fixture
def environment(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()

    engine = initialize_database(tmp_path / "events.db")
    factory = create_session_factory(engine)

    detector = EntropyDetector(
        sandbox_path=sandbox,
    )

    analyzer = EventAnalyzer(
        load_config(),
        entropy_detector=detector,
    )

    handler = RDRSFileHandler(
        analyzer=analyzer,
        session_factory=factory,
        sandbox_root=sandbox,
    )

    try:
        yield sandbox, factory, handler
    finally:
        engine.dispose()


def records(factory):
    with factory() as session:
        return list(session.scalars(
            select(FileEvent).order_by(FileEvent.id)
        ))


def test_complete_file_lifecycle(environment):
    sandbox, factory, handler = environment

    source = sandbox / "sample.txt"
    destination = sandbox / "sample.locked"

    source.write_text("Safe test data")
    handler.on_created(FileCreatedEvent(str(source)))

    source.write_text("Updated safe test data")
    handler.on_modified(FileModifiedEvent(str(source)))

    source.rename(destination)
    handler.on_moved(FileMovedEvent(
        str(source), str(destination)
    ))

    destination.unlink()
    handler.on_deleted(FileDeletedEvent(str(destination)))

    saved = records(factory)

    assert [row.event_type for row in saved] == [
        "created", "modified", "moved", "deleted",
    ]

    assert saved[0].entropy is not None
    assert saved[1].entropy is not None
    assert saved[2].entropy is None
    assert saved[3].entropy is None

    assert saved[2].destination_path == str(destination)
    assert saved[2].file_extension == ".locked"

    assert all(row.process_id is None for row in saved)
    assert all(row.timestamp is not None for row in saved)


def test_normal_entropy_persisted(environment):
    sandbox, factory, handler = environment

    path = sandbox / "normal.txt"
    path.write_bytes(b"A" * 1024)

    handler.on_modified(FileModifiedEvent(str(path)))

    assert records(factory)[0].entropy == 0.0


def test_duplicate_entropy_persisted(environment):
    sandbox, factory, handler = environment

    path = sandbox / "sample.bin"
    path.write_bytes(bytes(range(256)) * 256)

    handler.on_modified(FileModifiedEvent(str(path)))
    handler.on_modified(FileModifiedEvent(str(path)))

    saved = records(factory)

    assert len(saved) == 2
    assert saved[0].entropy == 8.0
    assert saved[1].entropy == 8.0


def test_missing_file_entropy(environment):
    sandbox, factory, handler = environment

    handler.on_modified(FileModifiedEvent(
        str(sandbox / "missing.txt")
    ))

    assert records(factory)[0].entropy is None


def test_outside_path_rejected(environment):
    sandbox, factory, handler = environment

    handler.on_created(FileCreatedEvent(
        str(sandbox.parent / "outside.txt")
    ))

    assert records(factory) == []


def test_symlink_rejected(environment):
    sandbox, factory, handler = environment

    target = sandbox.parent / "outside.txt"
    target.write_text("Safe external test data")

    link = sandbox / "link.txt"
    link.symlink_to(target)

    handler.on_created(FileCreatedEvent(str(link)))

    assert records(factory) == []


def test_external_rename_rejected(environment):
    sandbox, factory, handler = environment

    handler.on_moved(FileMovedEvent(
        str(sandbox / "sample.txt"),
        str(sandbox.parent / "outside.txt"),
    ))

    assert records(factory) == []


def test_directory_ignored(environment):
    sandbox, factory, handler = environment

    folder = sandbox / "folder"
    folder.mkdir()

    handler.on_created(DirCreatedEvent(str(folder)))

    assert records(factory) == []


def test_handler_retention(environment):
    sandbox, factory, handler = environment

    handler.event_max_records = 3

    for index in range(6):
        path = sandbox / f"{index}.txt"
        path.write_text("Safe test data")
        handler.on_created(FileCreatedEvent(str(path)))

    saved = records(factory)

    assert len(saved) == 3
    assert [Path(row.file_path).name for row in saved] == [
        "3.txt", "4.txt", "5.txt",
    ]


def test_storage_failure_isolation(environment):
    sandbox, factory, handler = environment

    path = sandbox / "sample.txt"
    path.write_text("Safe test data")

    with patch(
        "app.core.file_monitor.persist_file_event",
        side_effect=RuntimeError("Simulated storage failure"),
    ), patch(
        "app.core.file_monitor.log_event"
    ) as logger:

        handler.on_created(FileCreatedEvent(str(path)))

        assert any(
            call.args[0] == "errors"
            and "Filesystem telemetry persistence failed"
            in call.args[1]
            for call in logger.call_args_list
        )

    assert records(factory) == []

    handler.on_modified(FileModifiedEvent(str(path)))

    assert len(records(factory)) == 1


def test_storage_without_analyzer(environment):
    sandbox, factory, handler = environment

    handler.analyzer = None

    path = sandbox / "sample.txt"
    path.touch()

    handler.on_created(FileCreatedEvent(str(path)))

    saved = records(factory)

    assert len(saved) == 1
    assert saved[0].entropy is None


def test_missing_sandbox_rejected():
    with pytest.raises(ValueError):
        RDRSFileHandler(session_factory=MagicMock())


@pytest.mark.parametrize("value", [
    0, -1, True, False, None, "100", 1.5, 1000001,
])
def test_invalid_retention(value):
    with pytest.raises(ValueError):
        RDRSFileHandler(event_max_records=value)


def test_legacy_handler():
    analyzer = MagicMock()
    analyzer.process_event.return_value = []

    handler = RDRSFileHandler(analyzer=analyzer)

    handler.on_created(FileCreatedEvent(
        "data/sandbox/sample.txt"
    ))

    analyzer.process_event.assert_called_once_with(
        "created", "data/sandbox/sample.txt"
    )

    assert handler.record_event(
        "created", "data/sandbox/sample.txt"
    ) is None
