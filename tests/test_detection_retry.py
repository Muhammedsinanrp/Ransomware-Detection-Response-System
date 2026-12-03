"""Stable retry identity and uncertainty regression tests."""

import json
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from app.database.detection_identity import detection_fingerprint
from app.database.detection_retry import DetectionRetryGuard


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def data():
    return {
        "timestamp": START,
        "scope": "filesystem",
        "scope_key": json.dumps(["data/sandbox"]),
        "score": 25,
        "severity": "low",
        "evidence_json": json.dumps([{
            "timestamp": START.isoformat(),
            "alert": {
                "type": "average_high_entropy",
                "simulation_mode": True,
                "average_entropy": 8.0,
            },
        }]),
    }


def test_initial_state():
    guard = DetectionRetryGuard()

    assert guard.pending_fingerprint() is None

    confirm = Mock(return_value=True)

    assert guard.reconcile(confirm) is None
    confirm.assert_not_called()


def test_remember_exact_identity(data):
    guard = DetectionRetryGuard()

    expected = detection_fingerprint(data)

    assert guard.remember(data) == expected
    assert guard.pending_fingerprint() == expected


def test_same_identity_is_idempotent(data):
    guard = DetectionRetryGuard()

    first = guard.remember(data)

    for _ in range(10):
        assert guard.remember(deepcopy(data)) == first

    assert guard.pending_fingerprint() == first


def test_original_data_is_frozen(data):
    guard = DetectionRetryGuard()

    original = deepcopy(data)
    expected = guard.remember(data)

    data["score"] = 65
    data["severity"] = "warning"

    confirm = Mock(return_value=True)

    assert guard.pending_fingerprint() == expected
    assert guard.reconcile(confirm) is True

    confirm.assert_called_once_with(original)


@pytest.mark.parametrize("changes", [
    {"timestamp": START + timedelta(seconds=1)},
    {"score": 65},
    {"severity": "warning"},
    {"scope_key": json.dumps(["another-scope"])},
])
def test_conflicting_identity_rejected(data, changes):
    guard = DetectionRetryGuard()

    expected = guard.remember(data)

    with pytest.raises(RuntimeError, match="Unresolved"):
        guard.remember({**data, **changes})

    assert guard.pending_fingerprint() == expected


@pytest.mark.parametrize("response", [
    False, None, 0, 1, "true", [], {},
])
def test_unconfirmed_result_retains_identity(data, response):
    guard = DetectionRetryGuard()

    expected = guard.remember(data)

    confirm = Mock(return_value=response)

    assert guard.reconcile(confirm) is False
    assert guard.pending_fingerprint() == expected

    confirm.assert_called_once_with(data)


@pytest.mark.parametrize("error", [
    RuntimeError("Database unavailable"),
    OSError("Storage failure"),
    TimeoutError("Confirmation timed out"),
    KeyboardInterrupt(),
])
def test_confirmation_exception_retains_identity(data, error):
    guard = DetectionRetryGuard()

    expected = guard.remember(data)

    with pytest.raises(type(error)):
        guard.reconcile(Mock(side_effect=error))

    assert guard.pending_fingerprint() == expected


def test_positive_confirmation_clears_pending(data):
    guard = DetectionRetryGuard()

    guard.remember(data)

    assert guard.reconcile(
        Mock(return_value=True)
    ) is True

    assert guard.pending_fingerprint() is None


def test_repeated_confirmation_after_recovery(data):
    guard = DetectionRetryGuard()
    guard.remember(data)

    confirm = Mock(return_value=True)

    assert guard.reconcile(confirm) is True
    assert guard.reconcile(confirm) is None

    confirm.assert_called_once()


def test_new_identity_after_confirmation(data):
    guard = DetectionRetryGuard()

    first = guard.remember(data)

    assert guard.reconcile(
        Mock(return_value=True)
    ) is True

    second = guard.remember({
        **data,
        "timestamp": START + timedelta(seconds=1),
    })

    assert first != second
    assert guard.pending_fingerprint() == second


def test_confirmation_callback_mutation_isolated(data):
    guard = DetectionRetryGuard()

    original = deepcopy(data)
    expected = guard.remember(data)

    def mutate(snapshot):
        snapshot.clear()
        return False

    assert guard.reconcile(mutate) is False
    assert guard.pending_fingerprint() == expected

    confirm = Mock(return_value=True)

    assert guard.reconcile(confirm) is True
    confirm.assert_called_once_with(original)


@pytest.mark.parametrize("callback", [
    None, False, True, 123, "invalid",
])
def test_invalid_confirmation_callback(data, callback):
    guard = DetectionRetryGuard()

    expected = guard.remember(data)

    with pytest.raises(ValueError, match="callback"):
        guard.reconcile(callback)

    assert guard.pending_fingerprint() == expected


def test_invalid_identity_does_not_change_state(data):
    guard = DetectionRetryGuard()

    expected = guard.remember(data)

    with pytest.raises(ValueError):
        guard.remember({**data, "score": 101})

    assert guard.pending_fingerprint() == expected


def test_concurrent_identical_retries(data):
    guard = DetectionRetryGuard()

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(
            guard.remember,
            [deepcopy(data) for _ in range(32)],
        ))

    assert len(set(results)) == 1
    assert guard.pending_fingerprint() == results[0]


def test_concurrent_conflicting_identities(data):
    guard = DetectionRetryGuard()

    candidates = [
        {
            **data,
            "timestamp": START + timedelta(seconds=index),
        }
        for index in range(16)
    ]

    def remember(candidate):
        try:
            return guard.remember(candidate)
        except RuntimeError:
            return None

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(remember, candidates))

    accepted = [
        result for result in results
        if result is not None
    ]

    assert len(accepted) == 1
    assert guard.pending_fingerprint() == accepted[0]


def test_concurrent_confirmation_only_once(data):
    guard = DetectionRetryGuard()
    guard.remember(data)

    confirm = Mock(return_value=True)

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(
            lambda _: guard.reconcile(confirm),
            range(16),
        ))

    assert results.count(True) == 1
    assert results.count(None) == 15

    confirm.assert_called_once()


def test_uncertain_commit_recovery(data):
    guard = DetectionRetryGuard()

    expected = guard.remember(data)

    confirm = Mock(side_effect=[
        TimeoutError("Confirmation unavailable"),
        False,
        True,
    ])

    with pytest.raises(TimeoutError):
        guard.reconcile(confirm)

    assert guard.pending_fingerprint() == expected

    assert guard.reconcile(confirm) is False
    assert guard.pending_fingerprint() == expected

    assert guard.reconcile(confirm) is True
    assert guard.pending_fingerprint() is None

    for call in confirm.call_args_list:
        assert detection_fingerprint(
            call.args[0]
        ) == expected
