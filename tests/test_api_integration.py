"""Integration tests for the simulation-only RDRS API."""

import hashlib
import shutil
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.api.main import app
from app.api.storage import read_database
from app.database.models import Base, Incident


PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def environment(tmp_path, monkeypatch):
    shutil.copyfile(
        PROJECT_ROOT / "config.yaml",
        tmp_path / "config.yaml",
    )

    data = tmp_path / "data"
    data.mkdir()
    (data / "sandbox").mkdir()
    (data / "quarantine").mkdir(mode=0o700)
    (tmp_path / "logs").mkdir()

    monkeypatch.chdir(tmp_path)

    database = data / "rdrs.db"
    engine = create_engine(f"sqlite:///{database}")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        session.add_all([
            Incident(
                id=1,
                severity="warning",
                threat_score=40,
                description="Warning simulation",
                status="closed",
                simulation_mode=True,
                scope="filesystem",
            ),
            Incident(
                id=2,
                severity="critical",
                threat_score=95,
                description="Critical simulation",
                status="open",
                simulation_mode=True,
                scope="filesystem",
                event_count=4,
            ),
            Incident(
                id=3,
                severity="critical",
                threat_score=100,
                description="Excluded non-simulation record",
                status="open",
                simulation_mode=False,
            ),
        ])
        session.commit()

    engine.dispose()

    with TestClient(
        app,
        base_url="http://127.0.0.1",
    ) as client:
        yield client, database


def test_health(environment):
    client, _ = environment
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "online",
        "simulation_mode": True,
        "automatic_response": False,
        "database_access": "read-only",
    }


def test_summary(environment):
    client, _ = environment
    assert client.get("/api/summary").json() == {
        "total": 2,
        "critical": 1,
        "warning": 1,
        "open": 1,
    }


def test_incident_order(environment):
    client, _ = environment
    response = client.get("/api/incidents")
    assert response.status_code == 200
    assert [row["id"] for row in response.json()] == [2, 1]


def test_incident_limit(environment):
    client, _ = environment
    response = client.get("/api/incidents?limit=1")
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["id"] == 2


def test_incident_detail(environment):
    client, _ = environment
    response = client.get("/api/incidents/2")
    assert response.status_code == 200
    assert response.json()["threat_score"] == 95
    assert response.json()["event_count"] == 4


@pytest.mark.parametrize("incident_id", [3, 999999])
def test_hidden_or_missing_incident(environment, incident_id):
    client, _ = environment
    assert client.get(
        f"/api/incidents/{incident_id}"
    ).status_code == 404


@pytest.mark.parametrize("limit", ["0", "-1", "201", "abc", "1.5"])
def test_invalid_limit(environment, limit):
    client, _ = environment
    assert client.get(
        f"/api/incidents?limit={limit}"
    ).status_code == 422


@pytest.mark.parametrize("incident_id", [
    "invalid", "0", "-1", str(2**63), str(10**100)
])
@pytest.mark.parametrize("suffix", ["", "/report"])
def test_invalid_incident_id(environment, incident_id, suffix):
    client, _ = environment
    assert client.get(
        f"/api/incidents/{incident_id}{suffix}"
    ).status_code == 422


def test_pdf_report(environment):
    client, _ = environment
    response = client.get("/api/incidents/2/report")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF-")
    assert response.content.rstrip().endswith(b"%%EOF")
    assert 'filename="RDRS-2.pdf"' in (
        response.headers["content-disposition"]
    )


@pytest.mark.parametrize("incident_id", [3, 999999])
def test_missing_pdf(environment, incident_id):
    client, _ = environment
    assert client.get(
        f"/api/incidents/{incident_id}/report"
    ).status_code == 404


def test_dashboard(environment):
    client, _ = environment
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "RDRS" in response.text
    assert "frame-ancestors" in (
        response.headers["content-security-policy"]
    )


def test_security_headers(environment):
    client, _ = environment
    headers = client.get("/api/health").headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cache-control"] == "no-store"


def test_untrusted_host(environment):
    client, _ = environment
    assert client.get(
        "/api/health",
        headers={"Host": "untrusted.example"},
    ).status_code == 400


def test_read_only_connection(environment):
    with read_database() as connection:
        assert connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA trusted_schema"
        ).fetchone()[0] == 0

        with pytest.raises(sqlite3.OperationalError):
            connection.execute(
                "UPDATE incidents SET threat_score = 0"
            )


def test_read_only_uri(environment):
    with read_database() as connection:
        connection.execute("PRAGMA query_only = OFF")

        with pytest.raises(sqlite3.OperationalError):
            connection.execute(
                "UPDATE incidents SET threat_score = 0"
            )


def test_api_does_not_modify_database(environment):
    client, database = environment
    before = hashlib.sha256(database.read_bytes()).hexdigest()

    for endpoint in [
        "/api/health",
        "/api/summary",
        "/api/incidents",
        "/api/incidents/2",
        "/api/incidents/2/report",
    ]:
        assert client.get(endpoint).status_code == 200

    after = hashlib.sha256(database.read_bytes()).hexdigest()
    assert before == after


def test_write_endpoint_rejected(environment):
    client, _ = environment
    assert client.post("/api/incidents", json={}).status_code == 405


def test_database_unavailable(environment):
    client, database = environment
    database.rename(database.with_suffix(".unavailable"))
    response = client.get("/api/health")
    assert response.status_code == 503
    assert response.json()["detail"] == "Incident database unavailable"


def test_simulation_mode_required(environment):
    client, _ = environment
    config = Path("config.yaml")
    original = config.read_text()
    assert "simulation_mode: true" in original
    config.write_text(
        original.replace(
            "simulation_mode: true",
            "simulation_mode: false",
        )
    )
    assert client.get("/api/health").status_code == 503


def test_unexpected_database_path(environment):
    client, _ = environment
    config = Path("config.yaml")
    original = config.read_text()
    assert "data/rdrs.db" in original
    config.write_text(
        original.replace("data/rdrs.db", "data/other.db")
    )
    assert client.get("/api/health").status_code == 503



def test_incident_simulation_serialization(environment):
    client, _ = environment

    response = client.get("/api/incidents")
    assert response.status_code == 200

    incidents = response.json()
    assert len(incidents) == 2

    for incident in incidents:
        value = incident["simulation_mode"]
        assert type(value) is int
        assert value == 1

        detail = client.get(
            f"/api/incidents/{incident['id']}"
        )

        assert detail.status_code == 200
        assert type(detail.json()["simulation_mode"]) is int
        assert detail.json()["simulation_mode"] == 1


def test_dashboard_simulation_safety_indicators(environment):
    client, _ = environment

    response = client.get("/")
    assert response.status_code == 200

    for indicator in (
        "SIMULATION MODE",
        "Automatic containment: disabled",
        "Dashboard database access: read-only",
    ):
        assert indicator in response.text
