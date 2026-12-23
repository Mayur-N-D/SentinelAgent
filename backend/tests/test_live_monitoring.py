from fastapi.testclient import TestClient
from app.main import app
from app.core.db import Base, engine

Base.metadata.create_all(bind=engine)
client = TestClient(app)
ANALYST_HEADERS = {"X-Operator-Key": "analyst-demo-key"}


def test_ingest_benign_event():
    res = client.post(
        "/api/v1/events/ingest",
        headers=ANALYST_HEADERS,
        json={
            "event_type": "ssh_auth",
            "source_ip": "192.0.2.55",
            "username": "alice",
            "action": "login_attempt",
            "outcome": "success",
            "severity": "info",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["is_malicious"] is False
    assert data["incident_id"] is None


def test_ingest_malicious_event_creates_incident():
    res = client.post(
        "/api/v1/events/ingest",
        headers=ANALYST_HEADERS,
        json={
            "event_type": "process_exec",
            "source_ip": "198.51.100.77",
            "username": "www-data",
            "action": "privilege_escalation",
            "outcome": "blocked",
            "severity": "high",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["is_malicious"] is True
    assert data["incident_id"] is not None
    assert data["score"] >= 0.7


def test_events_list_and_stats():
    ev_res = client.get("/api/v1/events?minutes=60&limit=50", headers=ANALYST_HEADERS)
    assert ev_res.status_code == 200
    assert isinstance(ev_res.json(), list)
    assert len(ev_res.json()) >= 2

    st_res = client.get("/api/v1/events/stats?minutes=60", headers=ANALYST_HEADERS)
    assert st_res.status_code == 200
    stats = st_res.json()
    assert stats["total_events"] >= 2
    assert stats["malicious_events"] >= 1
    assert "by_severity" in stats


def test_live_simulation_start_and_stop():
    start_res = client.post(
        "/api/v1/demo/simulation/start",
        headers=ANALYST_HEADERS,
        json={"interval_seconds": 0.2},
    )
    assert start_res.status_code == 200
    assert start_res.json()["running"] is True

    dup_res = client.post(
        "/api/v1/demo/simulation/start",
        headers=ANALYST_HEADERS,
        json={"interval_seconds": 0.2},
    )
    assert dup_res.status_code == 409

    status_res = client.get("/api/v1/demo/simulation/status", headers=ANALYST_HEADERS)
    assert status_res.status_code == 200
    assert status_res.json()["running"] is True

    stop_res = client.post("/api/v1/demo/simulation/stop", headers=ANALYST_HEADERS)
    assert stop_res.status_code == 200
    assert stop_res.json()["running"] is False
