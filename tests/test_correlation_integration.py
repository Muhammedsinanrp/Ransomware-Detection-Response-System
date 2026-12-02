from unittest.mock import MagicMock, patch

import pytest

from app.core.config import load_config
from app.core.file_monitor import RDRSFileHandler
from app.core.cpu_worker import CPUWorker
from app.detectors.alert_correlator import AlertCorrelator


@pytest.fixture
def correlator():
    return AlertCorrelator(load_config())


def fs_alert(kind="rapid_modifications", **changes):
    alert = {
        "type": kind,
        "file_path": "data/sandbox/sample.txt",
        "detected": True,
        "simulation_mode": True,
    }
    alert.update(changes)
    return alert


def cpu_alert(**changes):
    alert = {
        "type": "cpu_spike",
        "pid": 12345,
        "create_time": 1700000000.0,
        "cpu_percent": 95.0,
        "detected": True,
        "simulation_mode": True,
    }
    alert.update(changes)
    return alert


def feed_filesystem(correlator, alerts):
    analyzer = MagicMock()
    analyzer.process_event.return_value = alerts

    handler = RDRSFileHandler(
        analyzer=analyzer,
        correlator=correlator,
    )

    with patch("app.core.file_monitor.log_event") as logger:
        handler.analyze_event(
            "modified",
            "data/sandbox/sample.txt",
        )

    return logger


def feed_cpu(correlator, alerts):
    worker = CPUWorker(correlator=correlator)

    with patch.object(
        worker.detector,
        "scan_new_alerts",
        return_value=alerts,
    ), patch("app.core.cpu_worker.log_event") as logger:
        assert worker.scan_once() == alerts

    return logger


def test_filesystem_correlation(correlator):
    feed_filesystem(correlator, [fs_alert()])

    result = correlator.snapshot()[0]

    assert result["scope"] == "filesystem"
    assert result["threat_score"] == 40
    assert result["severity"] == "warning"


def test_filesystem_combined_score(correlator):
    feed_filesystem(correlator, [
        fs_alert(),
        fs_alert("mass_renames"),
    ])

    result = correlator.snapshot()[0]

    assert result["threat_score"] == 70
    assert result["severity"] == "critical"


def test_rename_double_count_prevention(correlator):
    feed_filesystem(correlator, [
        fs_alert("mass_renames"),
        fs_alert("mass_extension_changes"),
    ])

    result = correlator.snapshot()[0]

    assert result["threat_score"] == 30
    assert result["evidence_count"] == 2


def test_entropy_combined_score(correlator):
    feed_filesystem(correlator, [
        fs_alert(),
        fs_alert("mass_renames"),
        fs_alert("high_entropy"),
    ])

    result = correlator.snapshot()[0]

    assert result["threat_score"] == 95
    assert result["severity"] == "critical"


def test_cpu_correlation(correlator):
    feed_cpu(correlator, [cpu_alert()])

    result = correlator.snapshot()[0]

    assert result["scope"] == "process"
    assert result["threat_score"] == 15
    assert result["severity"] == "low"


def test_shared_scope_isolation(correlator):
    feed_filesystem(correlator, [fs_alert()])
    feed_cpu(correlator, [cpu_alert()])

    results = {
        item["scope"]: item
        for item in correlator.snapshot()
    }

    assert len(results) == 2
    assert results["filesystem"]["threat_score"] == 40
    assert results["process"]["threat_score"] == 15
    assert results["filesystem"]["process_attributed"] is False


def test_filesystem_raw_and_correlated_logging(correlator):
    logger = feed_filesystem(correlator, [fs_alert()])

    messages = [
        call.args[1]
        for call in logger.call_args_list
        if call.args[0] == "alerts"
    ]

    assert len(messages) == 2
    assert messages[0].startswith("SIMULATED RANSOMWARE ALERT:")
    assert messages[1].startswith("SIMULATED CORRELATED ALERT:")


def test_cpu_raw_and_correlated_logging(correlator):
    logger = feed_cpu(correlator, [cpu_alert()])

    messages = [
        call.args[1]
        for call in logger.call_args_list
        if call.args[0] == "alerts"
    ]

    assert len(messages) == 2
    assert messages[0].startswith("SIMULATED CPU SPIKE ALERT:")
    assert messages[1].startswith("SIMULATED CORRELATED ALERT:")


def test_filesystem_invalid_path_rejected(correlator):
    logger = feed_filesystem(correlator, [
        fs_alert(file_path="/etc/passwd"),
    ])

    assert correlator.snapshot() == []

    assert any(
        call.args[0] == "errors"
        and "Filesystem correlation rejected" in call.args[1]
        for call in logger.call_args_list
    )


def test_cpu_invalid_identity_rejected(correlator):
    logger = feed_cpu(correlator, [
        cpu_alert(create_time=None),
    ])

    assert correlator.snapshot() == []

    assert any(
        call.args[0] == "errors"
        and "CPU correlation rejected" in call.args[1]
        for call in logger.call_args_list
    )


def test_filesystem_recovers_after_rejection(correlator):
    feed_filesystem(correlator, [
        fs_alert(file_path="/etc/passwd"),
        fs_alert(),
    ])

    assert correlator.snapshot()[0]["threat_score"] == 40


def test_cpu_recovers_after_rejection(correlator):
    feed_cpu(correlator, [
        cpu_alert(pid=-1),
        cpu_alert(),
    ])

    assert correlator.snapshot()[0]["threat_score"] == 15


def test_filesystem_duplicate_score(correlator):
    feed_filesystem(correlator, [
        fs_alert(),
        fs_alert(),
    ])

    result = correlator.snapshot()[0]

    assert result["threat_score"] == 40
    assert result["evidence_count"] == 1


def test_cpu_duplicate_score(correlator):
    feed_cpu(correlator, [
        cpu_alert(),
        cpu_alert(),
    ])

    result = correlator.snapshot()[0]

    assert result["threat_score"] == 15
    assert result["evidence_count"] == 1


@pytest.mark.parametrize("source", ["filesystem", "cpu"])
def test_non_simulation_evidence_rejected(correlator, source):
    if source == "filesystem":
        feed_filesystem(correlator, [
            fs_alert(simulation_mode=False),
        ])
    else:
        feed_cpu(correlator, [
            cpu_alert(simulation_mode=False),
        ])

    assert correlator.snapshot() == []


def test_simulation_flag_preserved(correlator):
    feed_filesystem(correlator, [fs_alert()])
    feed_cpu(correlator, [cpu_alert()])

    for result in correlator.snapshot():
        assert result["simulation_mode"] is True


def test_no_alerts_no_correlation(correlator):
    feed_filesystem(correlator, [])
    feed_cpu(correlator, [])

    assert correlator.snapshot() == []
