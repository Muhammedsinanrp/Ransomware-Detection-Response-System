
"""Restricted incident authorization integration tests."""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import text

from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.core.incident_authorization import (
    IncidentAuthorization,
    IncidentAuthorizationError,
)
from app.core.authorization_repository import (
    AuthorizationRepositoryError,
)
from app.core.event_observation_capture import (
    EventObservationCapture,
)
from app.core.event_alert_binding import (
    EventAlertBindingValidator,
)
from app.core.response_coordinator import ResponseCoordinator
from app.detectors.alert_correlator import AlertCorrelator
from app.database.connection import initialize_database


@pytest.fixture
def environment(tmp_path, monkeypatch):
    config = load_config()
    project = Path.cwd().resolve()
    root = tmp_path.resolve()

    assert not root.is_relative_to(project)
    assert config.app.simulation_mode is True

    monkeypatch.chdir(root)

    for name in (
        "data",
        "data/sandbox",
        "data/quarantine",
        "logs",
    ):
        Path(name).mkdir(mode=0o700)

    database = root / "data/rdrs.db"
    engine = initialize_database(str(database))
    database.chmod(0o600)

    source = root / "data/sandbox/sample.txt"
    source.write_bytes(b"Harmless authorization test")

    original_hash = sha256(
        source.read_bytes()
    ).hexdigest()

    try:
        manager = IncidentManager(config, engine)
        coordinator = ResponseCoordinator(config, manager)
        adapter = IncidentAuthorization(config, coordinator)
        capture = EventObservationCapture(config)
        validator = EventAlertBindingValidator(config)
        correlator = AlertCorrelator(config)

        observation = capture.capture(
            "modified", str(source)
        )

        timestamp = datetime.now(timezone.utc)

        entropy = {
            "type": "high_entropy",
            "file_path": str(source),
            "entropy": 7.9,
            "threshold": manager.thresholds["high_entropy"],
            "detected": True,
            "simulation_mode": True,
        }

        alert = {
            "type": "rapid_modifications",
            "file_path": str(source),
            "destination_path": None,
            "total_events": 20,
            "modifications": 20,
            "renames": 0,
            "extension_changes": 0,
            "simulation_mode": True,
        }

        correlator.ingest(entropy, timestamp)

        rename = {
            "type": "mass_renames",
            "file_path": str(source),
            "destination_path": str(
                root / "data/sandbox/sample.locked"
            ),
            "total_events": 20,
            "modifications": 10,
            "renames": 10,
            "extension_changes": 10,
            "simulation_mode": True,
        }

        correlator.ingest(rename, timestamp)

        result = correlator.ingest(alert, timestamp)

        assert result["severity"] == "critical"

        binding = validator.bind(
            observation,
            alert,
            correlated_at=timestamp,
        )

        binding = validator.validate_correlation(
            binding, result
        )

        response = manager.process(result)

        assert response["severity"] == "critical"

        yield SimpleNamespace(
            config=config,
            engine=engine,
            adapter=adapter,
            coordinator=coordinator,
            binding=binding,
            result=result,
            response=response,
        )

        assert sha256(
            source.read_bytes()
        ).hexdigest() == original_hash

        assert not list(
            (root / "data/quarantine").iterdir()
        )

    finally:
        engine.dispose()


def count_claims(env):
    with env.engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT COUNT(*) "
                "FROM response_authorizations"
            )
        ).scalar_one()


def submit(env):
    return env.adapter.claim(
        env.binding,
        env.result,
        env.response,
    )


def test_valid_committed_claim(environment):
    env = environment

    authorization = submit(env)

    assert authorization.status == "claimed"
    assert authorization.simulation_mode is True
    assert authorization.event_id == (
        env.binding.observation.event_id
    )
    assert authorization.binding_id == (
        env.binding.binding_id
    )
    assert authorization.incident_id == (
        env.response["incident_id"]
    )
    assert count_claims(env) == 1
    assert env.adapter.blocked is False


def test_duplicate_claim_blocks_adapter(environment):
    env = environment

    submit(env)

    with pytest.raises(AuthorizationRepositoryError):
        submit(env)

    assert env.adapter.blocked is True
    assert count_claims(env) == 1

    with pytest.raises(
        IncidentAuthorizationError,
        match="suspended",
    ):
        submit(env)

    assert count_claims(env) == 1


def test_missing_binding(environment):
    env = environment

    assert env.adapter.claim(
        None, env.result, env.response
    ) is None

    assert count_claims(env) == 0


def test_invalid_binding(environment):
    env = environment

    with pytest.raises(IncidentAuthorizationError):
        env.adapter.claim(
            object(), env.result, env.response
        )

    assert count_claims(env) == 0


@pytest.mark.parametrize(
    "target,field,value",
    [
        ("result", "severity", "warning"),
        ("response", "severity", "warning"),
        ("response", "action", "skipped"),
    ],
)
def test_noncritical_or_uncommitted_filter(
    environment, target, field, value
):
    env = environment

    result = env.result.copy()
    response = env.response.copy()

    selected = result if target == "result" else response
    selected[field] = value

    assert env.adapter.claim(
        env.binding, result, response
    ) is None

    assert count_claims(env) == 0
    assert env.adapter.blocked is False


@pytest.mark.parametrize("target", ["result", "response"])
def test_nonsimulation_rejected(environment, target):
    env = environment

    result = env.result.copy()
    response = env.response.copy()

    selected = result if target == "result" else response
    selected["simulation_mode"] = False

    with pytest.raises(IncidentAuthorizationError):
        env.adapter.claim(
            env.binding, result, response
        )

    assert count_claims(env) == 0


def test_repository_failure_suspends(
    environment, monkeypatch
):
    env = environment

    failure = Mock(
        side_effect=RuntimeError("Synthetic failure")
    )

    monkeypatch.setattr(
        env.adapter._repository,
        "_claim_authorization",
        failure,
    )

    with pytest.raises(RuntimeError):
        submit(env)

    assert env.adapter.blocked is True

    with pytest.raises(IncidentAuthorizationError):
        submit(env)

    assert failure.call_count == 1
    assert count_claims(env) == 0


def test_interrupt_suspends(environment, monkeypatch):
    env = environment

    monkeypatch.setattr(
        env.adapter._repository,
        "_claim_authorization",
        Mock(side_effect=KeyboardInterrupt),
    )

    with pytest.raises(KeyboardInterrupt):
        submit(env)

    assert env.adapter.blocked is True
    assert count_claims(env) == 0


def test_invalid_repository_result(
    environment, monkeypatch
):
    env = environment

    monkeypatch.setattr(
        env.adapter._repository,
        "_claim_authorization",
        Mock(return_value=None),
    )

    with pytest.raises(IncidentAuthorizationError):
        submit(env)

    assert env.adapter.blocked is True
    assert count_claims(env) == 0


@pytest.mark.parametrize(
    "capture_failure",
    [False, True],
)
def test_real_handler_authorization(
    environment, monkeypatch, capture_failure
):
    from threading import Lock

    from app.core.file_monitor import RDRSFileHandler
    from app.core.safe_observation import SafeObservation

    env = environment
    root = Path.cwd().resolve()

    source = root / "data/sandbox/sample.txt"

    original_hash = sha256(
        source.read_bytes()
    ).hexdigest()

    manager = env.coordinator.incident_manager
    correlator = AlertCorrelator(env.config)
    capture = EventObservationCapture(env.config)
    validator = EventAlertBindingValidator(env.config)

    if capture_failure:
        monkeypatch.setattr(
            capture,
            "capture",
            Mock(side_effect=ValueError(
                "Synthetic observation rejection"
            )),
        )

    timestamp = datetime.now(timezone.utc)

    for record in env.result["evidence"]:
        alert = record["alert"]

        if alert["type"] != "rapid_modifications":
            correlator.ingest(alert, timestamp)

    current_alert = next(
        record["alert"]
        for record in env.result["evidence"]
        if record["alert"]["type"] == "rapid_modifications"
    )

    analyzer = Mock()
    analyzer.process_event.return_value = [
        current_alert.copy()
    ]

    lock = Lock()

    handler = RDRSFileHandler(
        analyzer=analyzer,
        correlator=correlator,
        incident_manager=manager,
        dispatch_lock=lock,
        session_factory=manager.session_factory,
        sandbox_root=root / "data/sandbox",
        observation_adapter=SafeObservation(capture),
        binding_validator=validator,
        incident_authorization=env.adapter,
    )

    claims = []
    responses = []

    original_claim = handler.claim_incident
    original_persist = handler.persist_incident

    def record_persistence(result):
        assert lock.locked()

        response = original_persist(result)

        assert response is not None
        assert response["severity"] == "critical"

        responses.append(response)
        return response

    def record_claim(binding, result, response):
        assert lock.locked()
        assert len(responses) == 1

        claim = original_claim(
            binding, result, response
        )

        claims.append(claim)
        return claim

    monkeypatch.setattr(
        handler,
        "persist_incident",
        record_persistence,
    )

    monkeypatch.setattr(
        handler,
        "claim_incident",
        record_claim,
    )

    assert count_claims(env) == 0

    handler.analyze_event(
        "modified",
        str(source),
    )

    assert len(responses) == 1
    assert len(claims) == 1
    assert not lock.locked()

    if capture_failure:
        assert claims[0] is None
        assert count_claims(env) == 0

    else:
        claim = claims[0]

        assert claim is not None
        assert claim.status == "claimed"
        assert claim.simulation_mode is True

        assert claim.incident_id == (
            responses[0]["incident_id"]
        )

        assert count_claims(env) == 1
        assert env.adapter.blocked is False

    with env.engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []

        assert connection.execute(
            text("SELECT COUNT(*) FROM file_events")
        ).scalar_one() > 0

    assert sha256(
        source.read_bytes()
    ).hexdigest() == original_hash

    assert not list(
        (root / "data/quarantine").iterdir()
    )


def test_atomic_execution_transition(environment):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    env = environment

    claim = env.adapter.claim(
        env.binding,
        env.result,
        env.response,
    )

    assert claim.status == "claimed"

    first = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    second = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    executing = first._transition_authorization(
        claim,
        "executing",
    )

    assert executing.status == "executing"
    assert executing.authorization_id == claim.authorization_id
    assert executing.simulation_mode is True

    with pytest.raises(AuthorizationRepositoryError):
        second._transition_authorization(
            claim,
            "executing",
        )

    recovered = first._transition_authorization(
        executing,
        "recovery_required",
    )

    assert recovered.status == "recovery_required"

    with pytest.raises(AuthorizationRepositoryError):
        second._transition_authorization(
            executing,
            "completed",
        )

    with pytest.raises(AuthorizationRepositoryError):
        second._transition_authorization(
            recovered,
            "executing",
        )

    with env.engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT status, simulation_mode "
                "FROM response_authorizations"
            )
        ).fetchall()

        assert rows == [("recovery_required", 1)]

        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []

    assert count_claims(env) == 1

    assert not list(
        (Path.cwd() / "data/quarantine").iterdir()
    )


@pytest.mark.parametrize("attempt", range(10))
def test_concurrent_execution_transition(
    environment, attempt
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    env = environment

    claim = env.adapter.claim(
        env.binding,
        env.result,
        env.response,
    )

    assert claim.status == "claimed"

    repositories = [
        AuthorizationRepository(
            env.config,
            env.coordinator,
        )
        for _ in range(2)
    ]

    barrier = Barrier(2, timeout=10)

    def acquire(repository):
        barrier.wait()

        try:
            successor = repository._transition_authorization(
                claim,
                "executing",
            )

        except AuthorizationRepositoryError as error:
            return ("rejected", str(error))

        return ("accepted", successor)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(acquire, repository)
            for repository in repositories
        ]

        outcomes = [
            future.result(timeout=30)
            for future in futures
        ]

    accepted = [
        value for status, value in outcomes
        if status == "accepted"
    ]

    rejected = [
        value for status, value in outcomes
        if status == "rejected"
    ]

    assert len(accepted) == 1
    assert len(rejected) == 1

    assert "compare-and-swap rejected" in rejected[0]

    winner = accepted[0]

    assert winner.status == "executing"
    assert winner.authorization_id == claim.authorization_id
    assert winner.simulation_mode is True

    with env.engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT status, simulation_mode "
                "FROM response_authorizations"
            )
        ).fetchall()

        assert rows == [("executing", 1)]

    recovered = repositories[0]._transition_authorization(
        winner,
        "recovery_required",
    )

    assert recovered.status == "recovery_required"

    with env.engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []

        assert connection.execute(
            text(
                "SELECT status "
                "FROM response_authorizations"
            )
        ).scalar_one() == "recovery_required"

    assert count_claims(env) == 1

    assert not list(
        (Path.cwd() / "data/quarantine").iterdir()
    )


def _process_transition_worker(
    config,
    claim,
    barrier,
    outcomes,
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )
    from app.core.incident_manager import IncidentManager
    from app.core.response_coordinator import ResponseCoordinator
    from app.database.connection import initialize_database

    engine = None

    try:
        database = Path("data/rdrs.db").resolve()

        engine = initialize_database(str(database))

        manager = IncidentManager(config, engine)

        coordinator = ResponseCoordinator(
            config,
            manager,
        )

        repository = AuthorizationRepository(
            config,
            coordinator,
        )

        barrier.wait(timeout=20)

        try:
            successor = repository._transition_authorization(
                claim,
                "executing",
            )

        except AuthorizationRepositoryError as error:
            outcomes.put(("rejected", str(error)))

        else:
            outcomes.put(("accepted", successor))

    except BaseException as error:
        outcomes.put((
            "unexpected_error",
            repr(error),
        ))

    finally:
        if engine is not None:
            engine.dispose()


@pytest.mark.parametrize("attempt", range(5))
def test_cross_process_execution_transition(
    environment, attempt
):
    import multiprocessing

    from app.core.authorization_repository import (
        AuthorizationRepository,
    )

    env = environment

    claim = submit(env)

    assert claim.status == "claimed"

    context = multiprocessing.get_context("spawn")

    barrier = context.Barrier(2)
    outcomes = context.Queue()

    workers = [
        context.Process(
            target=_process_transition_worker,
            args=(
                env.config,
                claim,
                barrier,
                outcomes,
            ),
        )
        for _ in range(2)
    ]

    results = []

    try:
        for worker in workers:
            worker.start()

        for _ in workers:
            results.append(
                outcomes.get(timeout=40)
            )

        for worker in workers:
            worker.join(timeout=15)
            assert worker.exitcode == 0

    finally:
        for worker in workers:
            if worker.pid is None:
                continue

            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=5)

            if worker.is_alive():
                worker.kill()
                worker.join(timeout=5)

            worker.close()

        outcomes.close()
        outcomes.join_thread()

    assert not [
        item for item in results
        if item[0] == "unexpected_error"
    ], results

    accepted = [
        value for status, value in results
        if status == "accepted"
    ]

    rejected = [
        value for status, value in results
        if status == "rejected"
    ]

    assert len(accepted) == 1, results
    assert len(rejected) == 1, results

    assert "compare-and-swap rejected" in rejected[0]

    winner = accepted[0]

    assert winner.status == "executing"
    assert winner.authorization_id == claim.authorization_id
    assert winner.simulation_mode is True

    with env.engine.connect() as connection:
        assert connection.execute(
            text(
                "SELECT status, simulation_mode "
                "FROM response_authorizations"
            )
        ).fetchall() == [("executing", 1)]

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    recovered = repository._transition_authorization(
        winner,
        "recovery_required",
    )

    assert recovered.status == "recovery_required"

    with env.engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []

        assert connection.execute(
            text(
                "SELECT status "
                "FROM response_authorizations"
            )
        ).scalar_one() == "recovery_required"

    assert count_claims(env) == 1

    assert not list(
        (Path.cwd() / "data/quarantine").iterdir()
    )


def _interrupted_execution_worker(
    config,
    claim,
    channel,
):
    from threading import Event

    from app.core.authorization_repository import (
        AuthorizationRepository,
    )
    from app.core.incident_manager import IncidentManager
    from app.core.response_coordinator import ResponseCoordinator
    from app.database.connection import initialize_database

    engine = None

    try:
        database = Path("data/rdrs.db").resolve()
        engine = initialize_database(str(database))

        manager = IncidentManager(config, engine)
        coordinator = ResponseCoordinator(config, manager)

        repository = AuthorizationRepository(
            config,
            coordinator,
        )

        successor = repository._transition_authorization(
            claim,
            "executing",
        )

        channel.send(("executing", successor))

        # Wait for the parent to terminate this worker.
        Event().wait(60)

    except BaseException as error:
        channel.send(("error", repr(error)))

    finally:
        channel.close()

        if engine is not None:
            engine.dispose()


@pytest.mark.parametrize("attempt", range(3))
def test_abrupt_execution_restart(environment, attempt):
    import multiprocessing
    import signal

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )
    from app.core.incident_manager import IncidentManager
    from app.core.response_coordinator import ResponseCoordinator
    from app.database.connection import initialize_database

    env = environment

    claim = submit(env)
    assert claim.status == "claimed"

    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)

    worker = context.Process(
        target=_interrupted_execution_worker,
        args=(env.config, claim, sender),
    )

    try:
        worker.start()
        sender.close()

        assert receiver.poll(30), (
            "Worker transition timed out"
        )

        status, executing = receiver.recv()

        assert status == "executing", executing
        assert executing.status == "executing"
        assert executing.authorization_id == (
            claim.authorization_id
        )

        assert worker.is_alive()

        # Simulate an abrupt process crash.
        worker.kill()
        worker.join(timeout=10)

        assert worker.exitcode == -signal.SIGKILL

    finally:
        receiver.close()
        sender.close()

        if worker.pid is not None:
            if worker.is_alive():
                worker.kill()
                worker.join(timeout=10)

            worker.close()

    database = Path("data/rdrs.db").resolve()

    restarted_engine = initialize_database(
        str(database)
    )

    try:
        restarted_manager = IncidentManager(
            env.config,
            restarted_engine,
        )

        restarted_coordinator = ResponseCoordinator(
            env.config,
            restarted_manager,
        )

        restarted_repository = AuthorizationRepository(
            env.config,
            restarted_coordinator,
        )

        with restarted_engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT status, simulation_mode "
                    "FROM response_authorizations"
                )
            ).fetchall()

            assert rows == [("executing", 1)]

            assert connection.execute(
                text("PRAGMA integrity_check")
            ).scalar_one() == "ok"

            assert connection.execute(
                text("PRAGMA foreign_key_check")
            ).fetchall() == []

        # The original claim cannot acquire execution again.
        with pytest.raises(AuthorizationRepositoryError):
            restarted_repository._transition_authorization(
                claim,
                "executing",
            )

        # Explicit recovery in this controlled test only.
        recovered = (
            restarted_repository._transition_authorization(
                executing,
                "recovery_required",
            )
        )

        assert recovered.status == "recovery_required"

        with pytest.raises(AuthorizationRepositoryError):
            restarted_repository._transition_authorization(
                recovered,
                "executing",
            )

        with restarted_engine.connect() as connection:
            assert connection.execute(
                text(
                    "SELECT status "
                    "FROM response_authorizations"
                )
            ).scalar_one() == "recovery_required"

            assert connection.execute(
                text("PRAGMA integrity_check")
            ).scalar_one() == "ok"

        assert count_claims(env) == 1

        assert not list(
            (Path.cwd() / "data/quarantine").iterdir()
        )

    finally:
        restarted_engine.dispose()


@pytest.mark.parametrize(
    "final_status",
    [
        "claimed",
        "executing",
        "recovery_required",
        "completed",
        "failed",
    ],
)
def test_real_database_startup_guard(
    environment, final_status
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )
    from app.core.authorization_startup_guard import (
        AuthorizationStartupGuard,
        AuthorizationStartupError,
    )
    from app.database.connection import initialize_database

    env = environment

    guard = AuthorizationStartupGuard(env.engine)

    assert guard.require_clear()[
        "safe_to_initialize"
    ] is True

    claim = submit(env)

    assert claim.status == "claimed"

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    current = claim

    if final_status != "claimed":
        current = repository._transition_authorization(
            current,
            "executing",
        )

    if final_status in {
        "recovery_required",
        "completed",
        "failed",
    }:
        current = repository._transition_authorization(
            current,
            final_status,
        )

    assert current.status == final_status

    database = Path("data/rdrs.db").resolve()

    restarted_engine = initialize_database(
        str(database)
    )

    try:
        restarted_guard = AuthorizationStartupGuard(
            restarted_engine
        )

        before = sha256(
            database.read_bytes()
        ).hexdigest()

        assessment = restarted_guard.assess()

        assert assessment["simulation_mode"] is True

        assert assessment["status_counts"][
            final_status
        ] == 1

        assert sum(
            assessment["status_counts"].values()
        ) == 1

        if final_status in {
            "claimed",
            "executing",
            "recovery_required",
        }:
            assert assessment[
                "safe_to_initialize"
            ] is False

            assert assessment[
                "unresolved_count"
            ] == 1

            with pytest.raises(
                AuthorizationStartupError,
                match="Unresolved",
            ):
                restarted_guard.require_clear()

        else:
            assert assessment[
                "safe_to_initialize"
            ] is True

            assert assessment[
                "unresolved_count"
            ] == 0

            restarted_guard.require_clear()

        after = sha256(
            database.read_bytes()
        ).hexdigest()

        assert before == after

        with restarted_engine.connect() as connection:
            assert connection.execute(
                text("PRAGMA integrity_check")
            ).scalar_one() == "ok"

            assert connection.execute(
                text("PRAGMA foreign_key_check")
            ).fetchall() == []

            assert connection.execute(
                text(
                    "SELECT status, simulation_mode "
                    "FROM response_authorizations"
                )
            ).fetchall() == [(final_status, 1)]

        assert count_claims(env) == 1

        assert not list(
            (Path.cwd() / "data/quarantine").iterdir()
        )

    finally:
        restarted_engine.dispose()


def test_transactional_gate_allows_empty_database(environment):
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )

    env = environment

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
        require_clear=True,
    )

    assert count_claims(env) == 0

    claim = repository._claim_authorization(
        env.binding,
        env.result,
        env.response,
    )

    assert claim.status == "claimed"
    assert claim.simulation_mode is True
    assert count_claims(env) == 1


@pytest.mark.parametrize(
    "status",
    ["claimed", "executing", "recovery_required"],
)
def test_transactional_gate_blocks_unresolved(
    environment, status, monkeypatch
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    env = environment
    claim = submit(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
        require_clear=True,
    )

    if status != "claimed":
        claim = repository._transition_authorization(
            claim, "executing"
        )

    if status == "recovery_required":
        claim = repository._transition_authorization(
            claim, "recovery_required"
        )

    assert claim.status == status

    def unexpected_build(*args, **kwargs):
        pytest.fail(
            "Claim construction must not run "
            "while unresolved authorization exists"
        )

    monkeypatch.setattr(
        repository,
        "_build_authorization",
        unexpected_build,
    )

    database = Path("data/rdrs.db")

    before = sha256(
        database.read_bytes()
    ).hexdigest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Unresolved authorization requires review",
    ):
        repository._claim_authorization(
            env.binding,
            env.result,
            env.response,
        )

    assert count_claims(env) == 1

    assert sha256(
        database.read_bytes()
    ).hexdigest() == before

    with env.engine.connect() as connection:
        assert connection.execute(
            text(
                "SELECT status FROM response_authorizations"
            )
        ).scalar_one() == status

        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []


@pytest.mark.parametrize(
    "status",
    ["completed", "failed"],
)
def test_transactional_gate_allows_terminal_state(
    environment, status
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )

    env = environment

    claim = submit(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
        require_clear=True,
    )

    executing = repository._transition_authorization(
        claim, "executing"
    )

    terminal = repository._transition_authorization(
        executing, status
    )

    assert terminal.status == status

    with env.coordinator.incident_manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        repository._require_clear_authorizations(
            session
        )

        session.rollback()

    assert count_claims(env) == 1


@pytest.mark.parametrize(
    "invalid_policy",
    [None, 0, 1, "true", [], {}],
)
def test_transactional_gate_rejects_invalid_policy(
    environment, invalid_policy
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid authorization safety policy",
    ):
        AuthorizationRepository(
            environment.config,
            environment.coordinator,
            require_clear=invalid_policy,
        )

    assert count_claims(environment) == 0


@pytest.mark.parametrize("trial", range(10))
def test_concurrent_transactional_claim_gate(
    environment, trial
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    env = environment
    barrier = Barrier(2)

    repositories = [
        AuthorizationRepository(
            env.config,
            env.coordinator,
            require_clear=True,
        )
        for _ in range(2)
    ]

    assert count_claims(env) == 0

    def attempt(repository):
        barrier.wait(timeout=10)

        try:
            claim = repository._claim_authorization(
                env.binding,
                env.result,
                env.response,
            )

            return ("accepted", claim)

        except AuthorizationRepositoryError as error:
            return ("rejected", str(error))

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(attempt, repository)
            for repository in repositories
        ]

        outcomes = [
            future.result(timeout=30)
            for future in futures
        ]

    accepted = [
        value for status, value in outcomes
        if status == "accepted"
    ]

    rejected = [
        value for status, value in outcomes
        if status == "rejected"
    ]

    assert len(accepted) == 1, outcomes
    assert len(rejected) == 1, outcomes

    assert accepted[0].status == "claimed"
    assert accepted[0].simulation_mode is True

    assert (
        "Unresolved authorization requires review"
        in rejected[0]
    )

    assert count_claims(env) == 1

    with env.engine.connect() as connection:
        assert connection.execute(
            text(
                "SELECT status, simulation_mode "
                "FROM response_authorizations"
            )
        ).fetchall() == [("claimed", 1)]

        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []

    assert not list(
        Path("data/quarantine").iterdir()
    )


def test_adapter_enforces_transactional_gate(
    environment, monkeypatch
):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )

    env = environment

    assert env.adapter._repository._require_clear is True

    claim = submit(env)

    assert claim.status == "claimed"

    restarted = IncidentAuthorization(
        env.config,
        env.coordinator,
    )

    def unexpected_build(*args, **kwargs):
        pytest.fail(
            "Unresolved claim must block construction"
        )

    monkeypatch.setattr(
        restarted._repository,
        "_build_authorization",
        unexpected_build,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Unresolved authorization requires review",
    ):
        restarted.claim(
            env.binding,
            env.result,
            env.response,
        )

    assert restarted.blocked is True
    assert count_claims(env) == 1

    with env.engine.connect() as connection:
        assert connection.execute(
            text(
                "SELECT status, simulation_mode "
                "FROM response_authorizations"
            )
        ).fetchall() == [("claimed", 1)]

        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []

    assert not list(
        Path("data/quarantine").iterdir()
    )


def test_trusted_startup_empty_database(environment):
    env = environment

    assert env.adapter._repository.require_safe_startup() is True
    assert count_claims(env) == 0


@pytest.mark.parametrize(
    "status",
    [
        "claimed",
        "executing",
        "recovery_required",
        "completed",
        "failed",
    ],
)
def test_trusted_startup_lifecycle(environment, status):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    env = environment
    claim = submit(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
        require_clear=True,
    )

    if status != "claimed":
        claim = repository._transition_authorization(
            claim, "executing"
        )

    if status not in {"claimed", "executing"}:
        claim = repository._transition_authorization(
            claim, status
        )

    assert claim.status == status

    database = Path("data/rdrs.db")

    before = sha256(
        database.read_bytes()
    ).hexdigest()

    if status in {
        "claimed",
        "executing",
        "recovery_required",
    }:
        with pytest.raises(
            AuthorizationRepositoryError,
            match="Unresolved authorization requires review",
        ):
            repository.require_safe_startup()

    else:
        assert repository.require_safe_startup() is True

    assert count_claims(env) == 1

    assert sha256(
        database.read_bytes()
    ).hexdigest() == before

    with env.engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []


def test_trusted_startup_rejects_identity_failure(
    environment, monkeypatch
):
    from app.core.database_identity import (
        DatabaseIdentityError,
    )

    repository = environment.adapter._repository

    def reject(*args, **kwargs):
        raise DatabaseIdentityError(
            "Synthetic database identity failure"
        )

    monkeypatch.setattr(
        repository._guard,
        "validate_session",
        reject,
    )

    with pytest.raises(DatabaseIdentityError):
        repository.require_safe_startup()

    assert count_claims(environment) == 0


def test_secure_initialization_empty_database(environment):
    env = environment

    adapter = IncidentAuthorization.initialize_securely(
        env.config,
        env.coordinator,
    )

    assert type(adapter) is IncidentAuthorization
    assert adapter.blocked is False
    assert adapter._repository._require_clear is True
    assert count_claims(env) == 0

    claim = adapter.claim(
        env.binding,
        env.result,
        env.response,
    )

    assert claim.status == "claimed"
    assert count_claims(env) == 1


@pytest.mark.parametrize(
    "status",
    [
        "claimed",
        "executing",
        "recovery_required",
        "completed",
        "failed",
    ],
)
def test_secure_initialization_lifecycle(environment, status):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )

    env = environment
    claim = submit(env)

    repository = env.adapter._repository

    if status != "claimed":
        claim = repository._transition_authorization(
            claim, "executing"
        )

    if status not in {"claimed", "executing"}:
        claim = repository._transition_authorization(
            claim, status
        )

    assert claim.status == status

    database = Path("data/rdrs.db")

    before = sha256(
        database.read_bytes()
    ).hexdigest()

    if status in {
        "claimed",
        "executing",
        "recovery_required",
    }:
        with pytest.raises(
            AuthorizationRepositoryError,
            match="Unresolved authorization requires review",
        ):
            IncidentAuthorization.initialize_securely(
                env.config,
                env.coordinator,
            )

    else:
        adapter = IncidentAuthorization.initialize_securely(
            env.config,
            env.coordinator,
        )

        assert adapter.blocked is False

    assert count_claims(env) == 1

    assert sha256(
        database.read_bytes()
    ).hexdigest() == before


@pytest.mark.parametrize(
    "invalid_result",
    [False, None, 1, "true"],
)
def test_secure_initialization_rejects_invalid_assessment(
    environment, monkeypatch, invalid_result
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )
    from app.core.incident_authorization import (
        IncidentAuthorizationError,
    )

    monkeypatch.setattr(
        AuthorizationRepository,
        "require_safe_startup",
        lambda self: invalid_result,
    )

    with pytest.raises(
        IncidentAuthorizationError,
        match="Trusted startup assessment rejected",
    ):
        IncidentAuthorization.initialize_securely(
            environment.config,
            environment.coordinator,
        )

    assert count_claims(environment) == 0


def test_secure_initialization_database_failure(
    environment, monkeypatch
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )
    from app.core.database_identity import (
        DatabaseIdentityError,
    )

    def reject(self):
        raise DatabaseIdentityError(
            "Synthetic startup identity failure"
        )

    monkeypatch.setattr(
        AuthorizationRepository,
        "require_safe_startup",
        reject,
    )

    with pytest.raises(DatabaseIdentityError):
        IncidentAuthorization.initialize_securely(
            environment.config,
            environment.coordinator,
        )

    assert count_claims(environment) == 0


def test_secure_initialization_later_claim_is_blocked(
    environment
):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )

    env = environment

    first = IncidentAuthorization.initialize_securely(
        env.config,
        env.coordinator,
    )

    second = IncidentAuthorization.initialize_securely(
        env.config,
        env.coordinator,
    )

    claim = first.claim(
        env.binding,
        env.result,
        env.response,
    )

    assert claim.status == "claimed"

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Unresolved authorization requires review",
    ):
        second.claim(
            env.binding,
            env.result,
            env.response,
        )

    assert second.blocked is True
    assert count_claims(env) == 1

    with env.engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []
