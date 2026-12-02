from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor

import pytest

from app.core.config import load_config
from app.detectors.alert_correlator import AlertCorrelator


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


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


@pytest.mark.parametrize("kind,score,severity", [
    ("rapid_modifications", 40, "warning"),
    ("mass_renames", 30, "low"),
    ("mass_extension_changes", 30, "low"),
    ("high_entropy", 25, "low"),
])
def test_individual_filesystem_scores(
    correlator, kind, score, severity
):
    result = correlator.ingest(fs_alert(kind), START)

    assert result["threat_score"] == score
    assert result["severity"] == severity
    assert result["scope"] == "filesystem"


def test_combined_filesystem_score(correlator):
    for kind in (
        "rapid_modifications",
        "mass_renames",
        "mass_extension_changes",
        "high_entropy",
    ):
        result = correlator.ingest(fs_alert(kind), START)

    assert result["threat_score"] == 95
    assert result["severity"] == "critical"
    assert result["evidence_count"] == 4


def test_duplicate_indicator(correlator):
    for _ in range(5):
        result = correlator.ingest(fs_alert(), START)

    assert result["threat_score"] == 40
    assert result["evidence_count"] == 1


def test_correlated_rename_group(correlator):
    correlator.ingest(fs_alert("mass_renames"), START)

    result = correlator.ingest(
        fs_alert("mass_extension_changes"), START
    )

    assert result["threat_score"] == 30
    assert result["evidence_count"] == 2


def test_cpu_score(correlator):
    result = correlator.ingest(cpu_alert(), START)

    assert result["threat_score"] == 15
    assert result["scope"] == "process"
    assert result["severity"] == "low"
    assert result["process_attributed"] is False


def test_cpu_filesystem_isolation(correlator):
    correlator.ingest(fs_alert(), START)
    correlator.ingest(cpu_alert(), START)

    results = correlator.snapshot(START)

    assert len(results) == 2
    assert sorted(
        r["threat_score"] for r in results
    ) == [15, 40]


def test_multiple_processes(correlator):
    correlator.ingest(cpu_alert(pid=100), START)
    correlator.ingest(cpu_alert(pid=200), START)

    assert len(correlator.snapshot(START)) == 2


def test_pid_reuse(correlator):
    correlator.ingest(cpu_alert(), START)
    correlator.ingest(
        cpu_alert(create_time=1700000100.0), START
    )

    assert len(correlator.snapshot(START)) == 2


def test_duplicate_cpu_alert(correlator):
    correlator.ingest(cpu_alert(), START)
    result = correlator.ingest(cpu_alert(), START)

    assert result["evidence_count"] == 1
    assert result["threat_score"] == 15


def test_empty_snapshot(correlator):
    assert correlator.snapshot(START) == []


def test_evidence_expiration(correlator):
    correlator.ingest(fs_alert(), START)

    later = START + timedelta(
        seconds=correlator.window_seconds
    )

    assert correlator.snapshot(later) == []


def test_partial_expiration(correlator):
    correlator.ingest(fs_alert(), START)

    correlator.ingest(
        fs_alert("high_entropy"),
        START + timedelta(seconds=10),
    )

    results = correlator.snapshot(
        START + timedelta(
            seconds=correlator.window_seconds
        )
    )

    assert len(results) == 1
    assert results[0]["threat_score"] == 25
    assert results[0]["evidence_count"] == 1


def test_evidence_refresh(correlator):
    correlator.ingest(fs_alert(), START)

    correlator.ingest(
        fs_alert(),
        START + timedelta(seconds=10),
    )

    results = correlator.snapshot(
        START + timedelta(
            seconds=correlator.window_seconds
        )
    )

    assert results[0]["threat_score"] == 40


def test_reactivation_after_expiry(correlator):
    correlator.ingest(fs_alert(), START)

    later = START + timedelta(
        seconds=correlator.window_seconds + 1
    )

    assert correlator.snapshot(later) == []

    result = correlator.ingest(fs_alert(), later)

    assert result["threat_score"] == 40


@pytest.mark.parametrize("alert", [
    None,
    [],
    "invalid",
])
def test_invalid_alert_container(correlator, alert):
    with pytest.raises(TypeError):
        correlator.ingest(alert, START)


@pytest.mark.parametrize("kind", [
    None,
    123,
    "unsupported",
    "unknown_process",
])
def test_invalid_alert_type(correlator, kind):
    with pytest.raises(ValueError):
        correlator.ingest(fs_alert(kind), START)


@pytest.mark.parametrize("value", [
    None,
    "",
    "   ",
    123,
    "/etc/passwd",
    "data/sandbox/../../outside.txt",
])
def test_invalid_filesystem_path(correlator, value):
    with pytest.raises(ValueError):
        correlator.ingest(
            fs_alert(file_path=value), START
        )


def test_outside_destination(correlator):
    with pytest.raises(ValueError):
        correlator.ingest(
            fs_alert(
                "mass_renames",
                destination_path="/tmp/outside.txt",
            ),
            START,
        )


def test_valid_destination(correlator):
    result = correlator.ingest(
        fs_alert(
            "mass_renames",
            destination_path="data/sandbox/sample.simulated",
        ),
        START,
    )

    assert result["threat_score"] == 30


@pytest.mark.parametrize("pid", [
    None, 0, -1, True, "12345",
])
def test_invalid_pid(correlator, pid):
    with pytest.raises(ValueError):
        correlator.ingest(cpu_alert(pid=pid), START)


@pytest.mark.parametrize("created", [
    None,
    0,
    -1,
    True,
    "invalid",
    float("nan"),
    float("inf"),
])
def test_invalid_creation_time(correlator, created):
    with pytest.raises(ValueError):
        correlator.ingest(
            cpu_alert(create_time=created), START
        )


def test_unconfirmed_entropy(correlator):
    with pytest.raises(ValueError):
        correlator.ingest(
            fs_alert("high_entropy", detected=False),
            START,
        )


def test_unconfirmed_cpu(correlator):
    with pytest.raises(ValueError):
        correlator.ingest(
            cpu_alert(detected=False), START
        )


@pytest.mark.parametrize("value", [False, None, 1])
def test_simulation_required(correlator, value):
    with pytest.raises(ValueError):
        correlator.ingest(
            fs_alert(simulation_mode=value), START
        )


@pytest.mark.parametrize("timestamp", [
    datetime(2026, 1, 1),
    "invalid",
    123,
])
def test_invalid_timestamp(correlator, timestamp):
    with pytest.raises(ValueError):
        correlator.ingest(fs_alert(), timestamp)


def test_out_of_order_timestamp(correlator):
    correlator.ingest(
        fs_alert(), START + timedelta(seconds=10)
    )

    with pytest.raises(ValueError):
        correlator.ingest(fs_alert(), START)


def test_default_timestamp(correlator):
    result = correlator.ingest(fs_alert())

    assert result["threat_score"] == 40
    assert len(correlator.snapshot()) == 1


def test_timezone_normalization(correlator):
    local_timezone = timezone(
        timedelta(hours=5, minutes=30)
    )

    local_time = START.astimezone(local_timezone)

    result = correlator.ingest(
        fs_alert(), local_time
    )

    assert (
        result["evidence"][0]["timestamp"]
        == START.isoformat()
    )


def test_input_evidence_isolation(correlator):
    alert = fs_alert()

    correlator.ingest(alert, START)

    alert["file_path"] = "changed.txt"

    result = correlator.snapshot(START)[0]

    assert (
        result["evidence"][0]["alert"]["file_path"]
        == "data/sandbox/sample.txt"
    )


def test_output_evidence_isolation(correlator):
    result = correlator.ingest(fs_alert(), START)

    result["evidence"][0]["alert"]["type"] = "changed"

    current = correlator.snapshot(START)[0]

    assert (
        current["evidence"][0]["alert"]["type"]
        == "rapid_modifications"
    )


def test_simulation_mode_preserved(correlator):
    result = correlator.ingest(fs_alert(), START)

    assert result["simulation_mode"] is True
    assert result["process_attributed"] is False


def test_custom_window():
    config = load_config()
    config.monitoring.window_seconds = 5

    correlator = AlertCorrelator(config)
    correlator.ingest(fs_alert(), START)

    assert correlator.snapshot(
        START + timedelta(seconds=5)
    ) == []


def test_disabled_simulation_configuration():
    config = load_config()
    config.app.simulation_mode = False

    with pytest.raises(ValueError):
        AlertCorrelator(config)


def test_concurrent_ingestion(correlator):
    kinds = [
        "rapid_modifications",
        "mass_renames",
        "mass_extension_changes",
        "high_entropy",
    ] * 5

    def ingest(kind):
        return correlator.ingest(
            fs_alert(kind), START
        )

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(ingest, kinds))

    assert len(results) == 20

    snapshot = correlator.snapshot(START)

    assert len(snapshot) == 1
    assert snapshot[0]["threat_score"] == 95
    assert snapshot[0]["evidence_count"] == 4
