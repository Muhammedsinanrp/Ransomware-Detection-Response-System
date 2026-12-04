from dataclasses import FrozenInstanceError, replace
from datetime import timedelta, timezone
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid1, uuid4

import pytest

from app.core.config import load_config
from app.core.event_alert_binding import (
    EventAlertBinding,
    EventAlertBindingError,
    EventAlertBindingValidator,
)
from app.core.event_observation_capture import (
    EventObservationCapture,
)


@pytest.fixture
def environment(tmp_path, monkeypatch):
    config = load_config()

    root = tmp_path.resolve()
    production = Path("/home/kali/rdrs")

    assert root != production
    assert not root.is_relative_to(production)

    monkeypatch.chdir(root)

    for name in (
        "data",
        "data/sandbox",
        "data/quarantine",
        "logs",
    ):
        (root / name).mkdir(mode=0o700)

    source = root / "data/sandbox/sample.txt"
    source.write_text("Harmless synthetic evidence\n")

    original_hash = sha256(source.read_bytes()).hexdigest()

    capture = EventObservationCapture(config)
    validator = EventAlertBindingValidator(config)

    observation = capture.capture(
        "modified",
        str(source),
    )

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

    binding = validator.bind(
        observation,
        alert,
        correlated_at=observation.observed_at,
    )

    try:
        yield SimpleNamespace(
            root=root,
            config=config,
            source=source,
            capture=capture,
            validator=validator,
            observation=observation,
            alert=alert,
            binding=binding,
        )
    finally:
        assert sha256(source.read_bytes()).hexdigest() == original_hash
        assert not list((root / "data/quarantine").iterdir())
        assert not (root / "data/evidence_metadata").exists()
        assert not (root / "data/rdrs.db").exists()


def bind(env, alert=None, observation=None):
    if alert is None:
        alert = env.alert

    if observation is None:
        observation = env.observation

    return env.validator.bind(
        observation,
        alert,
        correlated_at=observation.observed_at,
    )


def test_valid_binding(environment):
    env = environment
    result = env.binding

    assert type(result) is EventAlertBinding
    assert result.binding_id.version == 4
    assert result.simulation_mode is True
    assert result.observation == env.observation
    assert result.observation is not env.observation
    assert result.alert_snapshot() == env.alert

    assert result.alert_sha256 == sha256(
        result.alert_json.encode("ascii")
    ).hexdigest()


def test_binding_is_frozen(environment):
    with pytest.raises(FrozenInstanceError):
        environment.binding.simulation_mode = False


def test_snapshot_is_independent(environment):
    result = environment.binding
    snapshot = result.alert_snapshot()
    snapshot["modifications"] = 999

    assert result.alert_snapshot()["modifications"] == 20


def test_input_alert_mutation_isolated(environment):
    env = environment
    env.alert["modifications"] = 999

    assert env.binding.alert_snapshot()["modifications"] == 20


def test_revalidation_returns_independent_record(environment):
    env = environment
    result = env.validator.validate(env.binding)

    assert result == env.binding
    assert result is not env.binding
    assert result.observation is not env.binding.observation


@pytest.mark.parametrize("value", [False, 1, None, "true"])
def test_binding_simulation_required(environment, value):
    with pytest.raises(
        EventAlertBindingError,
        match="Simulation mode required",
    ):
        replace(environment.binding, simulation_mode=value)


@pytest.mark.parametrize("value", [uuid1(), "invalid", None])
def test_invalid_binding_uuid(environment, value):
    with pytest.raises(
        EventAlertBindingError,
        match="Binding requires a UUID version 4",
    ):
        replace(environment.binding, binding_id=value)


def test_unique_binding_identifiers(environment):
    assert bind(environment).binding_id != environment.binding.binding_id


def test_invalid_observation_type(environment):
    with pytest.raises(
        EventAlertBindingError,
        match="Valid event observation required",
    ):
        replace(environment.binding, observation={})


@pytest.mark.parametrize("seconds", [0, 1, 5])
def test_valid_timestamp_boundaries(environment, seconds):
    result = replace(
        environment.binding,
        correlated_at=(
            environment.observation.observed_at
            + timedelta(seconds=seconds)
        ),
    )

    assert result.correlated_at.tzinfo is timezone.utc


@pytest.mark.parametrize("seconds", [-0.000001, 5.000001, 60])
def test_invalid_timestamp_boundaries(environment, seconds):
    with pytest.raises(
        EventAlertBindingError,
        match="Correlation timestamp outside observation window",
    ):
        replace(
            environment.binding,
            correlated_at=(
                environment.observation.observed_at
                + timedelta(seconds=seconds)
            ),
        )


def test_naive_timestamp_rejected(environment):
    with pytest.raises(
        EventAlertBindingError,
        match="Correlation timestamp must use UTC",
    ):
        replace(
            environment.binding,
            correlated_at=environment.binding.correlated_at.replace(
                tzinfo=None
            ),
        )


@pytest.mark.parametrize("value", [None, "0" * 64, 123])
def test_invalid_alert_digest(environment, value):
    with pytest.raises(
        EventAlertBindingError,
        match="Alert snapshot digest mismatch",
    ):
        replace(environment.binding, alert_sha256=value)


@pytest.mark.parametrize(
    "value",
    [None, "", "x" * 32769, "\u00e9"],
)
def test_invalid_snapshot_size_or_encoding(environment, value):
    with pytest.raises(
        EventAlertBindingError,
        match="Invalid alert snapshot size or encoding",
    ):
        replace(environment.binding, alert_json=value)


def test_malformed_json_rejected(environment):
    with pytest.raises(
        EventAlertBindingError,
        match="Invalid alert snapshot JSON",
    ):
        replace(environment.binding, alert_json="{")


def test_duplicate_json_key_rejected(environment):
    raw = "{\"type\":\"rapid_modifications\",\"type\":\"rapid_modifications\"}"

    with pytest.raises(EventAlertBindingError):
        replace(
            environment.binding,
            alert_json=raw,
            alert_sha256=sha256(raw.encode("ascii")).hexdigest(),
        )


def test_noncanonical_json_rejected(environment):
    with pytest.raises(
        EventAlertBindingError,
        match="Noncanonical alert snapshot",
    ):
        replace(
            environment.binding,
            alert_json=" " + environment.binding.alert_json,
        )


@pytest.mark.parametrize("value", ["[]", "null", "42"])
def test_snapshot_must_be_object(environment, value):
    with pytest.raises(
        EventAlertBindingError,
        match="Alert snapshot must be an object",
    ):
        replace(environment.binding, alert_json=value)


@pytest.mark.parametrize(
    "value",
    ["high_entropy", "cpu_spike", None],
)
def test_unsupported_binding_type(environment, value):
    with pytest.raises(
        EventAlertBindingError,
        match="Unsupported binding alert type",
    ):
        replace(environment.binding, alert_type=value)


def test_snapshot_type_mismatch(environment):
    with pytest.raises(
        EventAlertBindingError,
        match="Alert snapshot type mismatch",
    ):
        replace(environment.binding, alert_type="mass_renames")


@pytest.mark.parametrize("value", [False, 1, None])
def test_alert_simulation_required(environment, value):
    alert = dict(environment.alert, simulation_mode=value)

    with pytest.raises(
        EventAlertBindingError,
        match="Alert simulation mode required",
    ):
        bind(environment, alert)


@pytest.mark.parametrize(
    "field",
    sorted(EventAlertBindingValidator.REQUIRED_ALERT_FIELDS),
)
def test_missing_alert_fields(environment, field):
    alert = dict(environment.alert)
    del alert[field]

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid behavior alert schema",
    ):
        bind(environment, alert)


def test_extra_alert_field_rejected(environment):
    alert = dict(environment.alert, unexpected=True)

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid behavior alert schema",
    ):
        bind(environment, alert)


@pytest.mark.parametrize(
    "field",
    EventAlertBindingValidator.COUNTER_FIELDS,
)
@pytest.mark.parametrize("value", [-1, True, 1.5, "20", None])
def test_invalid_behavior_counters(environment, field, value):
    alert = dict(environment.alert)
    alert[field] = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid behavior counter",
    ):
        bind(environment, alert)


@pytest.mark.parametrize(
    "changes",
    [
        {"total_events": 0},
        {"total_events": 19},
        {"extension_changes": 1},
        {"renames": 1},
    ],
)
def test_inconsistent_counters(environment, changes):
    alert = dict(environment.alert, **changes)

    with pytest.raises(
        EventAlertBindingError,
        match="Inconsistent behavior counters",
    ):
        bind(environment, alert)


def test_threshold_not_satisfied(environment):
    alert = dict(
        environment.alert,
        total_events=19,
        modifications=19,
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Behavior alert threshold not satisfied",
    ):
        bind(environment, alert)


def test_missing_current_modification(environment):
    alert = dict(
        environment.alert,
        modifications=0,
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Current modification missing from counters",
    ):
        bind(environment, alert)


def test_relative_sandbox_path_accepted(environment):
    alert = dict(
        environment.alert,
        file_path="data/sandbox/sample.txt",
    )

    result = bind(environment, alert)

    assert result.observation == environment.observation


@pytest.mark.parametrize(
    "value",
    [
        "",
        "/outside/sample.txt",
        "data/sandbox/../sample.txt",
        "data/sandbox//sample.txt",
        "data/sandbox/./sample.txt",
        "data/quarantine/sample.txt",
        "data/sandbox/other.txt",
        "data/sandbox/bad\x00name",
        "data/sandbox/bad\nname",
        "x" * 4097,
    ],
)
def test_invalid_or_mismatched_paths(environment, value):
    alert = dict(environment.alert, file_path=value)

    with pytest.raises(EventAlertBindingError):
        bind(environment, alert)


def test_unexpected_destination_rejected(environment):
    alert = dict(
        environment.alert,
        destination_path="data/sandbox/other.txt",
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Unexpected binding alert destination",
    ):
        bind(environment, alert)


def test_invalid_binding_object(environment):
    with pytest.raises(
        EventAlertBindingError,
        match="Valid event-alert binding required",
    ):
        environment.validator.validate({})


def test_tampered_frozen_binding_rejected(environment):
    result = replace(environment.binding, binding_id=uuid4())

    object.__setattr__(result, "alert_sha256", "0" * 64)

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid binding identity",
    ):
        environment.validator.validate(result)


def test_configuration_simulation_mutation(environment):
    environment.config.app.simulation_mode = False

    with pytest.raises(
        EventAlertBindingError,
        match="Simulation mode required",
    ):
        environment.validator.validate(environment.binding)


def test_configuration_scope_mutation(environment):
    environment.config.monitoring.directories = ["/outside"]

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid binding monitoring scope",
    ):
        environment.validator.validate(environment.binding)


def test_configuration_quarantine_mutation(environment):
    environment.config.storage.quarantine = "/outside"

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid binding quarantine scope",
    ):
        environment.validator.validate(environment.binding)


def test_configuration_threshold_mutation(environment):
    environment.config.thresholds.rapid_modifications = 21

    with pytest.raises(
        EventAlertBindingError,
        match="Behavior alert threshold not satisfied",
    ):
        environment.validator.validate(environment.binding)



@pytest.mark.parametrize("value", [object(), float("nan"), float("inf")])
def test_invalid_canonical_serialization(value):
    with pytest.raises(
        EventAlertBindingError,
        match="Invalid alert serialization",
    ) as captured:
        EventAlertBinding._canonical_json(value)

    assert isinstance(captured.value.__cause__, (TypeError, ValueError))


def test_tampered_observation_timestamp(environment):
    observation = replace(environment.observation)

    object.__setattr__(
        observation,
        "observed_at",
        observation.observed_at.replace(tzinfo=None),
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Observation timestamp must use UTC",
    ):
        replace(environment.binding, observation=observation)


def test_tampered_observation_identity(environment):
    observation = replace(environment.observation)

    object.__setattr__(
        observation,
        "source_signature",
        (0,),
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid observation identity",
    ) as captured:
        replace(environment.binding, observation=observation)

    assert captured.value.__cause__ is not None


@pytest.mark.parametrize("value", [False, 1, None])
def test_direct_snapshot_simulation_rejection(environment, value):
    alert = dict(environment.alert, simulation_mode=value)
    raw = EventAlertBinding._canonical_json(alert)

    with pytest.raises(
        EventAlertBindingError,
        match="Alert simulation mode required",
    ):
        replace(
            environment.binding,
            alert_json=raw,
            alert_sha256=sha256(raw.encode("ascii")).hexdigest(),
        )


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "20", None])
def test_invalid_configured_behavior_threshold(environment, value):
    environment.config.thresholds.rapid_modifications = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid behavior threshold",
    ):
        environment.validator.validate(environment.binding)


@pytest.fixture
def moved_environment(environment):
    env = environment

    source = env.root / "data/sandbox/move-source.txt"
    destination = env.root / "data/sandbox/move-source.simulated"

    source.write_text("Harmless rename test evidence")
    expected_hash = sha256(source.read_bytes()).hexdigest()

    source.rename(destination)

    observation = env.capture.capture(
        "moved",
        str(source),
        destination_path=str(destination),
    )

    alert = {
        "type": "mass_renames",
        "file_path": str(source),
        "destination_path": str(destination),
        "total_events": 10,
        "modifications": 0,
        "renames": 10,
        "extension_changes": 10,
        "simulation_mode": True,
    }

    try:
        yield SimpleNamespace(
            env=env,
            source=source,
            destination=destination,
            observation=observation,
            alert=alert,
        )
    finally:
        assert not source.exists()
        assert destination.is_file()
        assert sha256(destination.read_bytes()).hexdigest() == expected_hash


@pytest.mark.parametrize(
    "kind",
    ["mass_renames", "mass_extension_changes"],
)
def test_valid_moved_observation(moved_environment, kind):
    moved = moved_environment
    alert = dict(moved.alert, type=kind)

    result = bind(moved.env, alert, moved.observation)

    assert result.observation.event_type == "moved"
    assert result.observation.destination_relative_path == (
        "data/sandbox/move-source.simulated"
    )
    assert result.observation.observed_relative_path == (
        result.observation.destination_relative_path
    )
    assert result.alert_snapshot() == alert


def test_moved_destination_mismatch(moved_environment):
    moved = moved_environment

    alert = dict(
        moved.alert,
        destination_path="data/sandbox/other.simulated",
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Alert destination observation mismatch",
    ):
        bind(moved.env, alert, moved.observation)


def test_missing_current_rename(moved_environment):
    moved = moved_environment

    alert = dict(
        moved.alert,
        type="rapid_modifications",
        total_events=20,
        modifications=20,
        renames=0,
        extension_changes=0,
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Current rename missing from counters",
    ):
        bind(moved.env, alert, moved.observation)


def test_valid_created_observation(environment):
    env = environment

    source = env.root / "data/sandbox/created.txt"
    source.write_text("Harmless creation test evidence")

    original_hash = sha256(source.read_bytes()).hexdigest()

    observation = env.capture.capture("created", str(source))

    alert = dict(
        env.alert,
        file_path=str(source),
        total_events=21,
    )

    result = bind(env, alert, observation)

    assert result.observation.event_type == "created"
    assert result.alert_snapshot() == alert
    assert sha256(source.read_bytes()).hexdigest() == original_hash


def test_missing_current_creation(environment):
    env = environment

    source = env.root / "data/sandbox/created.txt"
    source.write_text("Harmless creation test evidence")

    observation = env.capture.capture("created", str(source))

    alert = dict(
        env.alert,
        file_path=str(source),
        total_events=20,
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Current creation missing from counters",
    ):
        bind(env, alert, observation)


@pytest.mark.parametrize("extra", [True, False])
def test_direct_binding_schema_rejection(environment, extra):
    env = environment
    alert = dict(env.alert)

    if extra:
        alert["unexpected"] = True
    else:
        del alert["total_events"]

    raw = EventAlertBinding._canonical_json(alert)

    candidate = replace(
        env.binding,
        alert_json=raw,
        alert_sha256=sha256(raw.encode("ascii")).hexdigest(),
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid behavior alert schema",
    ):
        env.validator.validate(candidate)


def test_threshold_change_during_validation(environment, monkeypatch):
    env = environment
    original = env.validator._validate_counters
    previous = env.config.thresholds.rapid_modifications

    def change_threshold(*args, **kwargs):
        original(*args, **kwargs)
        env.config.thresholds.rapid_modifications = previous + 1

    monkeypatch.setattr(
        env.validator,
        "_validate_counters",
        change_threshold,
    )

    try:
        with pytest.raises(
            EventAlertBindingError,
            match="Binding thresholds changed during validation",
        ):
            env.validator.validate(env.binding)
    finally:
        env.config.thresholds.rapid_modifications = previous

    monkeypatch.setattr(env.validator, "_validate_counters", original)

    assert env.validator.validate(env.binding) == env.binding


@pytest.mark.parametrize("field", ["type", "file_path"])
@pytest.mark.parametrize("value", [None, 123, True])
def test_invalid_behavior_string_fields(environment, field, value):
    alert = dict(environment.alert)
    alert[field] = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid behavior alert field: " + field,
    ):
        bind(environment, alert)


@pytest.mark.parametrize("value", [123, True, [], {}])
def test_invalid_destination_field_type(environment, value):
    alert = dict(environment.alert, destination_path=value)

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid behavior destination",
    ):
        bind(environment, alert)



from copy import deepcopy
from app.detectors.alert_correlator import AlertCorrelator
from app.detectors.threat_scorer import ThreatScorer


@pytest.fixture
def correlation_environment(environment):
    env = environment
    correlator = AlertCorrelator(env.config)

    result = correlator.ingest(
        env.alert,
        env.binding.correlated_at,
    )

    assert result["threat_score"] == 40
    assert result["severity"] == "warning"
    assert result["evidence_count"] == 1

    return SimpleNamespace(
        env=env,
        correlator=correlator,
        result=result,
    )


_CORRELATION_UNSET = object()


def validate_correlation(context, result=_CORRELATION_UNSET):
    if result is _CORRELATION_UNSET:
        result = context.result

    return context.env.validator.validate_correlation(
        context.env.binding,
        result,
    )


def test_valid_real_correlation(correlation_environment):
    ctx = correlation_environment
    original = deepcopy(ctx.result)

    verified = validate_correlation(ctx)

    assert verified == ctx.env.binding
    assert verified is not ctx.env.binding
    assert verified.observation is not ctx.env.binding.observation
    assert ctx.result == original


@pytest.mark.parametrize("value", [None, [], 1, True, "invalid"])
def test_invalid_correlation_result_type(correlation_environment, value):
    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation result",
    ):
        validate_correlation(correlation_environment, value)


@pytest.mark.parametrize(
    "field",
    [
        "threat_score", "raw_score", "severity",
        "indicators", "score_breakdown", "simulation_mode",
        "scope", "scope_id", "window_seconds",
        "evidence_count", "evidence", "process_attributed",
    ],
)
def test_missing_correlation_fields(correlation_environment, field):
    result = deepcopy(correlation_environment.result)
    del result[field]

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation result schema",
    ):
        validate_correlation(correlation_environment, result)


def test_extra_correlation_field(correlation_environment):
    result = dict(correlation_environment.result, unexpected=True)

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation result schema",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("simulation_mode", False),
        ("simulation_mode", 1),
        ("process_attributed", True),
        ("process_attributed", 0),
        ("scope", "process"),
        ("scope", None),
    ],
)
def test_invalid_correlation_scope(correlation_environment, field, value):
    result = deepcopy(correlation_environment.result)
    result[field] = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid filesystem correlation scope",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize(
    "value",
    [None, [], [1], ["outside"], ["a", "b"], "sandbox"],
)
def test_invalid_correlation_scope_identity(correlation_environment, value):
    result = dict(correlation_environment.result, scope_id=value)

    with pytest.raises(
        EventAlertBindingError,
        match="Correlation sandbox scope mismatch",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize("value", [0, 59, 61, True, 60.0, "60"])
def test_invalid_configured_correlation_window(correlation_environment, value):
    ctx = correlation_environment
    ctx.env.config.monitoring.window_seconds = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation window",
    ):
        validate_correlation(ctx)


@pytest.mark.parametrize("value", [0, 59, 61, True, 60.0, "60"])
def test_correlation_window_mismatch(correlation_environment, value):
    result = dict(
        correlation_environment.result,
        window_seconds=value,
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Correlation window mismatch",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize("value", [0, 2, -1, True, 1.0, None])
def test_invalid_correlation_evidence_count(correlation_environment, value):
    result = dict(
        correlation_environment.result,
        evidence_count=value,
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation evidence count",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize("value", [None, {}, [], "invalid"])
def test_invalid_correlation_evidence_container(correlation_environment, value):
    result = dict(correlation_environment.result, evidence=value)

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation evidence count",
    ):
        validate_correlation(correlation_environment, result)


def test_excessive_correlation_evidence(correlation_environment):
    result = deepcopy(correlation_environment.result)
    result["evidence"] *= 6
    result["evidence_count"] = 6

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation evidence count",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize("value", [None, [], {}, {"alert": {}}])
def test_invalid_correlation_evidence_record(correlation_environment, value):
    result = deepcopy(correlation_environment.result)
    result["evidence"][0] = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation evidence record",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize(
    "value",
    [
        None, 1, "x" * 65, "invalid",
        "2026-01-01T12:00:00",
        "2026-01-01T12:00:00+05:30",
        "2026-01-01T12:00:00Z",
    ],
)
def test_invalid_correlation_timestamp(correlation_environment, value):
    result = deepcopy(correlation_environment.result)
    result["evidence"][0]["timestamp"] = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation evidence timestamp",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize("seconds", [0.000001, -60, -61])
def test_correlation_timestamp_outside_window(correlation_environment, seconds):
    ctx = correlation_environment
    result = deepcopy(ctx.result)

    result["evidence"][0]["timestamp"] = (
        ctx.env.binding.correlated_at
        + timedelta(seconds=seconds)
    ).isoformat()

    with pytest.raises(
        EventAlertBindingError,
        match="Correlation evidence outside current window",
    ):
        validate_correlation(ctx, result)


def test_current_evidence_timestamp_mismatch(correlation_environment):
    ctx = correlation_environment
    result = deepcopy(ctx.result)

    result["evidence"][0]["timestamp"] = (
        ctx.env.binding.correlated_at - timedelta(seconds=1)
    ).isoformat()

    with pytest.raises(
        EventAlertBindingError,
        match="Current evidence timestamp mismatch",
    ):
        validate_correlation(ctx, result)


@pytest.mark.parametrize(
    "value",
    [None, [], {}, {"simulation_mode": False}, {"simulation_mode": 1}],
)
def test_invalid_correlation_evidence_alert(correlation_environment, value):
    result = deepcopy(correlation_environment.result)
    result["evidence"][0]["alert"] = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation evidence alert",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize("value", [None, 1, "cpu_spike", "unknown_process"])
def test_invalid_correlation_evidence_type(correlation_environment, value):
    result = deepcopy(correlation_environment.result)
    result["evidence"][0]["alert"]["type"] = value

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid or duplicate evidence type",
    ):
        validate_correlation(correlation_environment, result)


def test_duplicate_correlation_evidence(correlation_environment):
    result = deepcopy(correlation_environment.result)
    result["evidence"].append(deepcopy(result["evidence"][0]))
    result["evidence_count"] = 2

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid or duplicate evidence type",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize("extra", [True, False])
def test_invalid_behavior_evidence_schema(correlation_environment, extra):
    result = deepcopy(correlation_environment.result)
    alert = result["evidence"][0]["alert"]

    if extra:
        alert["unexpected"] = True
    else:
        del alert["modifications"]

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid behavior evidence schema",
    ):
        validate_correlation(correlation_environment, result)


def test_current_evidence_identity_mismatch(correlation_environment):
    result = deepcopy(correlation_environment.result)
    result["evidence"][0]["alert"]["total_events"] = 21

    with pytest.raises(
        EventAlertBindingError,
        match="Current evidence identity mismatch",
    ):
        validate_correlation(correlation_environment, result)


def test_current_evidence_serialization_failure(correlation_environment):
    result = deepcopy(correlation_environment.result)
    result["evidence"][0]["alert"]["total_events"] = object()

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid current evidence snapshot",
    ) as captured:
        validate_correlation(correlation_environment, result)

    assert captured.value.__cause__ is not None


def test_current_bound_alert_missing(correlation_environment):
    result = deepcopy(correlation_environment.result)
    result["evidence"][0]["alert"]["type"] = "mass_renames"

    with pytest.raises(
        EventAlertBindingError,
        match="Current bound alert missing from evidence",
    ):
        validate_correlation(correlation_environment, result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("threat_score", 100),
        ("raw_score", 100),
        ("severity", "critical"),
        ("indicators", []),
        ("score_breakdown", {}),
    ],
)
def test_correlation_score_tampering(correlation_environment, field, value):
    result = deepcopy(correlation_environment.result)
    result[field] = value

    with pytest.raises(
        EventAlertBindingError,
        match="Correlation score mismatch: " + field,
    ):
        validate_correlation(correlation_environment, result)


def test_invalid_correlation_score_serialization(correlation_environment):
    result = deepcopy(correlation_environment.result)
    result["threat_score"] = object()

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid correlation score field",
    ) as captured:
        validate_correlation(correlation_environment, result)

    assert captured.value.__cause__ is not None


@pytest.mark.parametrize("age", [0, 1, 59.999999])
def test_valid_historical_evidence_window(environment, age):
    env = environment
    correlator = AlertCorrelator(env.config)
    current = env.binding.correlated_at

    historical = {
        "type": "high_entropy",
        "file_path": str(env.source),
        "detected": True,
        "simulation_mode": True,
    }

    correlator.ingest(
        historical,
        current - timedelta(seconds=age),
    )

    result = correlator.ingest(env.alert, current)

    assert result["evidence_count"] == 2
    assert result["threat_score"] == 65

    verified = env.validator.validate_correlation(
        env.binding,
        result,
    )

    assert verified == env.binding


def test_real_critical_correlation(environment):
    env = environment
    correlator = AlertCorrelator(env.config)
    current = env.binding.correlated_at

    historical = dict(
        env.alert,
        type="mass_renames",
        destination_path=str(
            env.root / "data/sandbox/sample.simulated"
        ),
        total_events=10,
        modifications=0,
        renames=10,
        extension_changes=0,
    )

    correlator.ingest(
        historical,
        current - timedelta(seconds=2),
    )

    result = correlator.ingest(env.alert, current)

    assert result["threat_score"] == 70
    assert result["severity"] == "critical"
    assert result["evidence_count"] == 2

    assert env.validator.validate_correlation(
        env.binding,
        result,
    ) == env.binding


@pytest.mark.parametrize("change", ["threshold", "window"])
def test_configuration_change_during_correlation(
    correlation_environment,
    monkeypatch,
    change,
):
    ctx = correlation_environment
    config = ctx.env.config
    original = ThreatScorer.calculate

    def calculate_and_mutate(self, *args, **kwargs):
        result = original(self, *args, **kwargs)

        if change == "threshold":
            config.thresholds.rapid_modifications += 1
        else:
            config.monitoring.window_seconds = 61

        return result

    with monkeypatch.context() as patch:
        patch.setattr(
            ThreatScorer,
            "calculate",
            calculate_and_mutate,
        )

        try:
            with pytest.raises(
                EventAlertBindingError,
                match="Configuration changed during correlation validation",
            ):
                validate_correlation(ctx)
        finally:
            config.thresholds.rapid_modifications = 20
            config.monitoring.window_seconds = 60

    assert validate_correlation(ctx) == ctx.env.binding


def test_matching_correlation_replay_current_limitation(
    correlation_environment,
):
    ctx = correlation_environment

    first = validate_correlation(ctx)
    second = validate_correlation(ctx)

    assert first == second
    assert first is not second
    assert first.binding_id == second.binding_id


def test_superseded_correlation_rejected(correlation_environment):
    ctx = correlation_environment

    newer = ctx.correlator.ingest(
        ctx.env.alert,
        ctx.env.binding.correlated_at + timedelta(seconds=1),
    )

    with pytest.raises(
        EventAlertBindingError,
        match="Correlation evidence outside current window",
    ):
        validate_correlation(ctx, newer)


# Phase 5: Aggregate entropy is contextual evidence only.

@pytest.fixture
def aggregate_binding_environment(environment):
    env = environment
    current = env.binding.correlated_at
    correlator = AlertCorrelator(env.config)

    aggregate = {
        "type": "average_high_entropy",
        "window_seconds": env.config.monitoring.window_seconds,
        "sample_count": env.config.monitoring.entropy_min_files,
        "average_entropy": 7.9,
        "maximum_entropy": 7.9,
        "minimum_entropy": 7.9,
        "simulation_mode": True,
        "threshold": 7.5,
        "minimum_files": env.config.monitoring.entropy_min_files,
        "maximum_files": env.config.monitoring.entropy_max_files,
        "sufficient_samples": True,
        "detected": True,
    }

    historical = current - timedelta(seconds=2)

    correlator.ingest(aggregate, historical)

    correlator.ingest({
        "type": "high_entropy",
        "file_path": str(env.source),
        "detected": True,
        "simulation_mode": True,
    }, historical)

    rename = dict(
        env.alert,
        type="mass_renames",
        destination_path=str(
            env.root / "data/sandbox/sample.locked"
        ),
        total_events=20,
        modifications=0,
        renames=20,
        extension_changes=20,
    )

    correlator.ingest(rename, historical)

    correlator.ingest(
        dict(rename, type="mass_extension_changes"),
        historical,
    )

    result = correlator.ingest(env.alert, current)

    assert result["evidence_count"] == 5
    assert result["threat_score"] == 95
    assert result["severity"] == "critical"

    return SimpleNamespace(
        env=env,
        result=result,
        aggregate=aggregate,
    )


def test_valid_five_record_aggregate_binding(
    aggregate_binding_environment,
):
    ctx = aggregate_binding_environment
    original = deepcopy(ctx.result)

    assert validate_correlation(ctx) == ctx.env.binding
    assert ctx.result == original


@pytest.mark.parametrize("field,value", [
    ("average_entropy", 9.0),
    ("average_entropy", -1.0),
    ("average_entropy", float("nan")),
    ("average_entropy", True),
    ("sample_count", 0),
    ("sample_count", True),
    ("detected", False),
    ("sufficient_samples", False),
    ("simulation_mode", False),
    ("threshold", 0.0),
    ("window_seconds", 120),
    ("minimum_files", 0),
    ("maximum_files", 0),
    ("maximum_entropy", 7.0),
    ("minimum_entropy", 8.0),
    ("file_path", "/etc/passwd"),
])
def test_malformed_aggregate_binding_rejected(
    aggregate_binding_environment,
    field,
    value,
):
    ctx = aggregate_binding_environment
    result = deepcopy(ctx.result)

    for record in result["evidence"]:
        if record["alert"]["type"] == "average_high_entropy":
            record["alert"][field] = value
            break
    else:
        pytest.fail("Aggregate evidence missing")

    with pytest.raises(EventAlertBindingError):
        validate_correlation(ctx, result)


def test_aggregate_cannot_create_independent_binding(
    aggregate_binding_environment,
):
    ctx = aggregate_binding_environment

    with pytest.raises(EventAlertBindingError):
        ctx.env.validator.bind(
            ctx.env.observation,
            ctx.aggregate,
            correlated_at=ctx.env.binding.correlated_at,
        )


def test_duplicate_aggregate_binding_rejected(
    aggregate_binding_environment,
):
    ctx = aggregate_binding_environment
    result = deepcopy(ctx.result)

    aggregate = next(
        record for record in result["evidence"]
        if record["alert"]["type"] == "average_high_entropy"
    )

    result["evidence"] = [
        record for record in result["evidence"]
        if record["alert"]["type"] != "high_entropy"
    ]

    result["evidence"].append(deepcopy(aggregate))

    assert len(result["evidence"]) == 5

    with pytest.raises(
        EventAlertBindingError,
        match="Invalid or duplicate evidence type",
    ):
        validate_correlation(ctx, result)
