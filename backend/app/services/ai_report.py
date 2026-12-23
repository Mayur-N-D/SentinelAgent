import json
from typing import Any
import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import settings
from app.models.entities import (
    AIIncidentReport,
    DetectionResult,
    Incident,
    Investigation,
    NormalizedEvent,
)
from app.services.audit import append_audit


class AIReportPayload(BaseModel):
    incident_summary: str = Field(min_length=5)
    what_happened: str = Field(min_length=5)
    supporting_evidence: list[str] = Field(default_factory=list)
    triggered_rules: list[str] = Field(default_factory=list)
    ml_analysis: str = Field(min_length=3)
    relevant_mitre_techniques: list[str] = Field(default_factory=list)
    risk_assessment: str = Field(min_length=5)
    recommended_investigation_steps: list[str] = Field(default_factory=list)
    conclusion: str = Field(min_length=5)
    missing_information: list[str] = Field(default_factory=list)


def gather_incident_evidence(db: Session, incident: Incident) -> dict[str, Any]:
    detections = db.scalars(
        select(DetectionResult)
        .where(DetectionResult.incident_id == incident.id)
        .order_by(DetectionResult.created_at.asc())
    ).all()
    det_event_ids = {d.event_id for d in detections}

    events = db.scalars(
        select(NormalizedEvent)
        .where((NormalizedEvent.id.in_(det_event_ids)) | (NormalizedEvent.source_ip == incident.source_ip))
        .order_by(NormalizedEvent.timestamp.desc())
        .limit(30)
    ).all()

    investigation = db.scalar(select(Investigation).where(Investigation.incident_id == incident.id))
    mitre_refs = (investigation.findings or {}).get("mitre", []) if investigation else []

    return {
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "score": incident.score,
            "source_ip": incident.source_ip,
            "details": incident.details,
            "created_at": incident.created_at.isoformat() if incident.created_at else None,
        },
        "mitre_references": mitre_refs,
        "detections": [
            {
                "id": d.id,
                "detector_type": d.detector_type,
                "rule_name": d.rule_name,
                "score": d.score,
                "severity": d.severity,
                "is_malicious": d.is_malicious,
                "details": d.details,
                "created_at": d.created_at.isoformat() if d.created_at else None,
            }
            for d in detections
        ],
        "events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "action": e.action,
                "outcome": e.outcome,
                "severity": e.severity,
                "source_ip": e.source_ip,
                "username": e.username,
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            }
            for e in events
        ],
    }


def _build_prompt(evidence: dict[str, Any]) -> str:
    return (
        "You are a senior SOC analyst. Generate a structured incident report strictly from the provided JSON evidence. "
        "NEVER fabricate events, detection scores, rule names, or MITRE ATT&CK IDs. "
        "Explicitly list any gaps in `missing_information` and clearly distinguish observed facts from AI interpretation.\n\n"
        "Return ONLY valid JSON matching this exact schema:\n"
        "{\n"
        '  "incident_summary": string,\n'
        '  "what_happened": string,\n'
        '  "supporting_evidence": string[],\n'
        '  "triggered_rules": string[],\n'
        '  "ml_analysis": string,\n'
        '  "relevant_mitre_techniques": string[],\n'
        '  "risk_assessment": string,\n'
        '  "recommended_investigation_steps": string[],\n'
        '  "conclusion": string,\n'
        '  "missing_information": string[]\n'
        "}\n\n"
        f"EVIDENCE:\n{json.dumps(evidence, default=str)}"
    )


def _strip_json_fences(text: str) -> str:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned


def _call_gemini(prompt: str) -> tuple[str, AIReportPayload]:
    if not settings.gemini_api_key:
        raise RuntimeError("GEMINI_API_KEY is not configured")
    model = settings.gemini_model
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
    }
    resp = httpx.post(
        url,
        params={"key": settings.gemini_api_key},
        json=body,
        headers={"Content-Type": "application/json"},
        timeout=25.0,
    )
    if resp.status_code >= 400:
        msg = resp.text[:300].replace(settings.gemini_api_key, "[REDACTED]")
        raise RuntimeError(f"HTTP {resp.status_code}: {msg}")
    data = resp.json()
    raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
    parsed = AIReportPayload.model_validate(json.loads(_strip_json_fences(raw_text)))
    return model, parsed


def _call_groq(prompt: str) -> tuple[str, AIReportPayload]:
    if not settings.groq_api_key:
        raise RuntimeError("GROQ_API_KEY is not configured")
    model = settings.groq_model
    url = "https://api.groq.com/openai/v1/chat/completions"
    body = {
        "model": model,
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": "You are a senior SOC analyst. Output valid JSON only."},
            {"role": "user", "content": prompt},
        ],
    }
    resp = httpx.post(
        url,
        json=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {settings.groq_api_key}",
        },
        timeout=25.0,
    )
    if resp.status_code >= 400:
        msg = resp.text[:300].replace(settings.groq_api_key, "[REDACTED]")
        raise RuntimeError(f"HTTP {resp.status_code}: {msg}")
    data = resp.json()
    raw_text = data["choices"][0]["message"]["content"]
    parsed = AIReportPayload.model_validate(json.loads(_strip_json_fences(raw_text)))
    return model, parsed


def generate_ai_report(db: Session, incident: Incident, operator_id: str) -> AIIncidentReport:
    evidence = gather_incident_evidence(db, incident)
    prompt = _build_prompt(evidence)

    errors: list[str] = []
    provider = ""
    model = ""
    payload: AIReportPayload | None = None

    try:
        model, payload = _call_groq(prompt)
        provider = "groq"
    except Exception as groq_exc:
        errors.append(f"groq: {groq_exc}")
        try:
            model, payload = _call_gemini(prompt)
            provider = "gemini"
        except Exception as exc:
            errors.append(f"gemini: {exc}")

    if payload is None:
        raise RuntimeError("AI report generation failed (" + "; ".join(errors) + ")")

    row = AIIncidentReport(
        incident_id=incident.id,
        provider=provider,
        model=model,
        report_data=payload.model_dump(),
        created_by=operator_id,
    )
    db.add(row)
    db.flush()
    append_audit(
        db,
        incident.id,
        operator_id,
        "ai_report.generated",
        {"report_id": row.id, "provider": provider, "model": model},
    )
    db.commit()
    db.refresh(row)
    return row
