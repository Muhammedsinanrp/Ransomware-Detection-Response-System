"""Local read-only RDRS API."""

import sqlite3
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Path as APIPath
from fastapi.responses import HTMLResponse, Response
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.storage import (
    get_summary,
    get_incidents,
    get_incident,
)
from app.reports.incident_pdf import generate_incident_pdf


app = FastAPI(
    title="RDRS Security Operations API",
    version="1.0.0",
    description="Simulation-only ransomware monitoring.",
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["localhost", "127.0.0.1", "[::1]"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


def database_call(function, *args):
    try:
        return function(*args)
    except (sqlite3.Error, RuntimeError, OSError, ValueError):
        raise HTTPException(
            status_code=503,
            detail="Incident database unavailable",
        ) from None


@app.get("/", response_class=HTMLResponse)
def dashboard():
    path = (
        Path(__file__).resolve().parents[1]
        / "dashboard" / "index.html"
    )

    return HTMLResponse(
        path.read_text(encoding="utf-8"),
        headers={
            "Content-Security-Policy":
                "default-src 'none'; "
                "style-src 'unsafe-inline'; "
                "script-src 'unsafe-inline'; "
                "connect-src 'self'; "
                "base-uri 'none'; "
                "frame-ancestors 'none'"
        },
    )


@app.get("/api/health")
def health():
    database_call(get_summary)

    return {
        "status": "online",
        "simulation_mode": True,
        "automatic_response": False,
        "database_access": "read-only",
    }


@app.get("/api/summary")
def summary():
    return database_call(get_summary)


@app.get("/api/incidents")
def incidents(limit: int = Query(50, ge=1, le=200)):
    return database_call(get_incidents, limit)


@app.get("/api/incidents/{incident_id}")
def incident(incident_id: int = APIPath(..., ge=1, le=2**63-1)):
    result = database_call(get_incident, incident_id)

    if result is None:
        raise HTTPException(404, "Incident not found")

    return result


@app.get("/api/incidents/{incident_id}/report")
def report(incident_id: int = APIPath(..., ge=1, le=2**63-1)):
    result = incident(incident_id)

    return Response(
        content=generate_incident_pdf(result),
        media_type="application/pdf",
        headers={
            "Content-Disposition":
                f'attachment; filename="RDRS-{incident_id}.pdf"'
        },
    )
