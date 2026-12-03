"""End-to-end protected dispatcher receipt recovery."""

from copy import deepcopy
from datetime import timedelta
from unittest.mock import patch

import pytest
from sqlalchemy import select, text

from app.database.detection_confirmation import (
    confirm_detection,
    confirm_detection_receipt,
)
from app.database.detection_identity import detection_fingerprint
from app.database.models import (
    Alert,
    DetectionReceipt,
    Incident,
    ThreatScore,
)
from tests.test_incident_manager import (
    independent_result,
)
from tests.test_protected_observation_dispatch import (
    environment,
    protected_dispatch,
    state,
    START,
    CONFIRM,
)


def rows(factory):
    with factory() as session:
        return tuple(
            len(session.scalars(select(model)).all())
            for model in (
                Alert,
                ThreatScore,
                Incident,
                DetectionReceipt,
            )
        )


def seed_warning(environment):
    dispatcher, _, _, factory = environment

    from app.core.config import load_config

    result = independent_result(
        load_config(),
        "rapid_modifications",
        START,
    )

    response = dispatcher.incident_manager.process(result)

    assert response["action"] == "created"
    assert rows(factory) == (1, 1, 1, 1)


def verify_merge(environment):
    dispatcher, _, _, factory = environment

    assert rows(factory) == (2, 2, 1, 2)

    with factory() as session:
        receipt = session.scalars(
            select(DetectionReceipt).where(
                DetectionReceipt.outcome == "merged"
            )
        ).one()

        assert (
            receipt.incoming_fingerprint
            != receipt.effective_fingerprint
        )

        score = session.scalars(
            select(ThreatScore).where(
                ThreatScore.fingerprint
                == receipt.effective_fingerprint
            )
        ).one()

        incident = session.get(
            Incident, receipt.incident_id
        )

        assert score.score == 65
        assert incident.threat_score == 65
        assert incident.event_count == 2
        assert receipt.simulation_mode is True

        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []

        return receipt.incoming_fingerprint


def test_merged_dispatch_confirmation(environment):
    dispatcher, _, _, factory = environment
    seed_warning(environment)

    assert protected_dispatch(environment)

    verify_merge(environment)

    assert (
        dispatcher.retry_guard.pending_fingerprint()
        is None
    )

    before = rows(factory)

    assert protected_dispatch(environment) is None
    assert rows(factory) == before


def test_merged_postcommit_exception(environment):
    dispatcher, _, _, factory = environment
    seed_warning(environment)

    original = dispatcher.incident_manager.process

    def uncertain(result):
        original(result)
        raise RuntimeError("Injected post-commit failure")

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=uncertain,
    ) as process:

        assert protected_dispatch(environment)
        process.assert_called_once()

    verify_merge(environment)

    assert (
        dispatcher.retry_guard.pending_fingerprint()
        is None
    )


@pytest.mark.parametrize("prune", [False, True])
def test_merged_confirmation_outage(environment, prune):
    dispatcher, _, _, factory = environment
    seed_warning(environment)

    before = deepcopy(state(dispatcher))

    with patch(
        CONFIRM,
        side_effect=[
            False,
            TimeoutError("Confirmation unavailable"),
        ],
    ):
        with pytest.raises(TimeoutError):
            protected_dispatch(environment)

    incoming = verify_merge(environment)

    assert (
        dispatcher.retry_guard.pending_fingerprint()
        == incoming
    )

    assert state(dispatcher) == before

    if prune:
        with factory() as session:
            session.query(Alert).delete()
            session.query(ThreatScore).delete()
            session.commit()

    expected = rows(factory)

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=AssertionError(
            "Unexpected duplicate write"
        ),
    ) as process:

        assert protected_dispatch(environment, 10)
        process.assert_not_called()

    assert rows(factory) == expected

    assert (
        dispatcher.retry_guard.pending_fingerprint()
        is None
    )


def test_merged_precommit_failure(environment):
    dispatcher, _, _, factory = environment
    seed_warning(environment)

    before = deepcopy(state(dispatcher))

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=RuntimeError(
            "Injected pre-commit failure"
        ),
    ) as process:

        with pytest.raises(
            RuntimeError,
            match="Injected pre-commit failure",
        ):
            protected_dispatch(environment)

        pending = (
            dispatcher.retry_guard.pending_fingerprint()
        )

        assert pending is not None

        with pytest.raises(
            RuntimeError, match="Unresolved"
        ):
            protected_dispatch(environment, 10)

        process.assert_called_once()

    assert rows(factory) == (1, 1, 1, 1)
    assert state(dispatcher) == before

    assert (
        dispatcher.retry_guard.pending_fingerprint()
        == pending
    )
