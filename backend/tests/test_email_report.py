import os

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("DEMO_MODE", "true")
os.environ.setdefault("ENVIRONMENT", "test")

from unittest.mock import MagicMock
import httpx
from fastapi.testclient import TestClient

from app.core.config import ADMIN_REPORT_RECIPIENT_EMAIL, settings
from app.core.db import Base, SessionLocal, engine
from app.main import app
from app.models.entities import AIIncidentReport

Base.metadata.create_all(engine)
client = TestClient(app)

ALICE = {"X-Operator-Key": "demo-alice-key-2026"}  # analyst
BOB = {"X-Operator-Key": "demo-bob-key-2026"}  # approver
CHARLIE = {"X-Operator-Key": "demo-charlie-key-2026"}  # admin


def _create_incident_with_ai_report(title_suffix: str = "") -> str:
    res = client.post(
        "/api/v1/demo/simulate-attack",
        headers=ALICE,
        json={"scenario": "brute_force", "intensity": 20},
    )
    assert res.status_code == 200
    incident_id = res.json()["incident"]["id"]

    inv_res = client.post(f"/api/v1/investigations/{incident_id}", headers=ALICE)
    assert inv_res.status_code == 200

    with SessionLocal() as db:
        row = AIIncidentReport(
            incident_id=incident_id,
            provider="gemini",
            model="gemini-2.0-flash",
            report_data={
                "incident_summary": f"Repeated SSH brute-force attempts detected {title_suffix}".strip(),
                "what_happened": "Multiple failed SSH logins originated from a single source IP <script>alert(1)</script>.",
                "supporting_evidence": ["20 failed SSH login events", "Threshold exceeded"],
                "triggered_rules": ["SSH Brute Force Rule"],
                "ml_analysis": "High anomaly score observed.",
                "relevant_mitre_techniques": ["T1110 - Brute Force"],
                "risk_assessment": "Medium to High risk of unauthorized access.",
                "recommended_investigation_steps": ["Review auth logs", "Verify source IP reputation"],
                "conclusion": "Likely automated credential attack.",
                "missing_information": ["Endpoint EDR telemetry not connected"],
            },
            created_by="op-analyst-01",
        )
        db.add(row)
        db.commit()

    return incident_id


def test_email_report_requires_auth():
    res = client.post("/api/v1/incidents/nonexistent/report/email")
    assert res.status_code == 401


def test_email_report_rejects_approver_role():
    incident_id = _create_incident_with_ai_report()
    res = client.post(f"/api/v1/incidents/{incident_id}/report/email", headers=BOB)
    assert res.status_code == 403


def test_email_report_404_when_incident_missing():
    res = client.post("/api/v1/incidents/does-not-exist/report/email", headers=ALICE)
    assert res.status_code == 404


def test_email_report_404_when_ai_report_missing():
    attack = client.post(
        "/api/v1/demo/simulate-attack",
        headers=ALICE,
        json={"scenario": "brute_force", "intensity": 15},
    )
    incident_id = attack.json()["incident"]["id"]
    res = client.post(f"/api/v1/incidents/{incident_id}/report/email", headers=ALICE)
    assert res.status_code == 404
    assert "ai investigation report" in res.json()["detail"].lower()


def test_email_report_503_when_resend_key_missing(monkeypatch):
    incident_id = _create_incident_with_ai_report()
    monkeypatch.setattr(settings, "resend_api_key", "")
    res = client.post(f"/api/v1/incidents/{incident_id}/report/email", headers=ALICE)
    assert res.status_code == 503
    assert ADMIN_REPORT_RECIPIENT_EMAIL not in res.text


def test_email_report_sends_via_resend_and_hides_admin_email(monkeypatch):
    incident_id = _create_incident_with_ai_report("case-1")
    monkeypatch.setattr(settings, "resend_api_key", "re_test_secret_key")
    monkeypatch.setattr(settings, "resend_from_email", "SentinelAgent <onboarding@resend.dev>")

    captured = {}

    def fake_post(url, json=None, headers=None, timeout=None):
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers
        captured["timeout"] = timeout
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"id": "email_12345"}
        return mock_resp

    monkeypatch.setattr(httpx, "post", fake_post)

    res = client.post(f"/api/v1/incidents/{incident_id}/report/email", headers=ALICE)
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "sent"
    assert body["email_id"] == "email_12345"
    assert ADMIN_REPORT_RECIPIENT_EMAIL not in res.text

    # Verify Resend API call details
    assert captured["url"] == "https://api.resend.com/emails"
    assert captured["headers"]["Authorization"] == "Bearer re_test_secret_key"
    assert captured["json"]["to"] == [ADMIN_REPORT_RECIPIENT_EMAIL]
    assert captured["json"]["from"] == "SentinelAgent <onboarding@resend.dev>"
    assert incident_id in captured["json"]["html"]
    assert "case-1" in captured["json"]["html"]
    assert "T1110 - Brute Force" in captured["json"]["text"]
    assert "<script>alert(1)</script>" not in captured["json"]["html"]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in captured["json"]["html"]

    # Verify audit event logged cleanly without exposing admin email
    audit = client.get(f"/api/v1/incidents/{incident_id}/audit", headers=ALICE)
    assert audit.status_code == 200
    assert audit.json()["valid"] is True
    assert ADMIN_REPORT_RECIPIENT_EMAIL not in audit.text
    assert any(e["event_type"] == "report.emailed" for e in audit.json()["events"])


def test_email_report_admin_role_allowed(monkeypatch):
    incident_id = _create_incident_with_ai_report("admin-case")
    monkeypatch.setattr(settings, "resend_api_key", "re_test_secret_key")

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"id": "email_admin_1"}
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: mock_resp)

    res = client.post(f"/api/v1/incidents/{incident_id}/report/email", headers=CHARLIE)
    assert res.status_code == 200
    assert res.json()["email_id"] == "email_admin_1"


def test_email_report_failure_does_not_affect_workflow(monkeypatch):
    incident_id = _create_incident_with_ai_report("failure-case")
    monkeypatch.setattr(settings, "resend_api_key", "re_test_secret_key")

    mock_resp = MagicMock()
    mock_resp.status_code = 422
    mock_resp.json.return_value = {"message": f"Invalid delivery for {ADMIN_REPORT_RECIPIENT_EMAIL}"}
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: mock_resp)

    fail_res = client.post(f"/api/v1/incidents/{incident_id}/report/email", headers=ALICE)
    assert fail_res.status_code == 502
    assert "422" in fail_res.json()["detail"]
    assert ADMIN_REPORT_RECIPIENT_EMAIL not in fail_res.text
    assert "re_test_secret_key" not in fail_res.text

    # Existing response proposal + approval workflow still succeeds unaffected
    prop = client.post(
        f"/api/v1/response/{incident_id}/proposals",
        headers=ALICE,
        json={"action": "Block IP", "rationale": "Contain brute force traffic", "risk": "medium"},
    )
    assert prop.status_code == 200
    approve = client.post(f"/api/v1/response/actions/{prop.json()['id']}/approve", headers=BOB)
    assert approve.status_code == 200


def test_email_report_timeout_returns_502(monkeypatch):
    incident_id = _create_incident_with_ai_report("timeout-case")
    monkeypatch.setattr(settings, "resend_api_key", "re_test_secret_key")

    def raise_timeout(*args, **kwargs):
        raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(httpx, "post", raise_timeout)

    res = client.post(f"/api/v1/incidents/{incident_id}/report/email", headers=ALICE)
    assert res.status_code == 502
    assert "timed out" in res.json()["detail"].lower()
    assert ADMIN_REPORT_RECIPIENT_EMAIL not in res.text
