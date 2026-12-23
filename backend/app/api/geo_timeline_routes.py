import ipaddress
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.auth import current_operator, require_roles
from app.core.db import get_db
from app.models.entities import AIIncidentReport, AuditEvent, DetectionResult, Incident, NormalizedEvent, ResponseAction
from app.services.ai_report import generate_ai_report

geo_timeline_router = APIRouter()


def classify_ip(ip_str: str) -> dict[str, Any]:
    """Classify an IP address without fabricating geolocation for private/reserved/unavailable IPs."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return {
            "ip": ip_str,
            "classification": "invalid",
            "geo_status": "unavailable",
            "reason": "Invalid IP address format",
            "lat": None,
            "lon": None,
            "country": None,
            "city": None,
        }

    if ip_obj.is_loopback:
        return {
            "ip": ip_str,
            "classification": "loopback",
            "geo_status": "unavailable",
            "reason": "Loopback address (non-routable)",
            "lat": None,
            "lon": None,
            "country": None,
            "city": None,
        }
    if ip_obj.is_private:
        return {
            "ip": ip_str,
            "classification": "private",
            "geo_status": "unavailable",
            "reason": "Private RFC1918 / internal network address",
            "lat": None,
            "lon": None,
            "country": None,
            "city": None,
        }
    # Check RFC 5737 documentation / reserved ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    doc_nets = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    ]
    if any(ip_obj in net for net in doc_nets) or ip_obj.is_reserved or ip_obj.is_multicast:
        return {
            "ip": ip_str,
            "classification": "reserved",
            "geo_status": "unavailable",
            "reason": "Reserved / RFC 5737 documentation range (no physical location)",
            "lat": None,
            "lon": None,
            "country": None,
            "city": None,
        }

    return {
        "ip": ip_str,
        "classification": "public",
        "geo_status": "unavailable",
        "reason": "Public IP — no local GeoIP database configured",
        "lat": None,
        "lon": None,
        "country": None,
        "city": None,
    }


@geo_timeline_router.get("/incidents/{incident_id}/timeline")
def incident_timeline(
    incident_id: str,
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")

    # 1. Correlate DetectionResults by incident_id
    detections = db.scalars(
        select(DetectionResult)
        .where(DetectionResult.incident_id == incident_id)
        .order_by(DetectionResult.created_at.asc())
    ).all()
    det_event_ids = {d.event_id for d in detections}

    # 2. Correlate NormalizedEvents by detection event_ids OR incident.source_ip
    events = db.scalars(
        select(NormalizedEvent)
        .where(
            (NormalizedEvent.id.in_(det_event_ids)) | (NormalizedEvent.source_ip == incident.source_ip)
        )
        .order_by(NormalizedEvent.timestamp.asc())
        .limit(200)
    ).all()

    # 3. AuditEvents & ResponseActions for incident
    audits = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.incident_id == incident_id)
        .order_by(AuditEvent.created_at.asc())
    ).all()
    actions = db.scalars(
        select(ResponseAction)
        .where(ResponseAction.incident_id == incident_id)
        .order_by(ResponseAction.created_at.asc())
    ).all()

    items: list[dict[str, Any]] = []
    seen_ips: set[str] = {incident.source_ip} if incident.source_ip else set()

    for ev in events:
        if ev.source_ip:
            seen_ips.add(ev.source_ip)
        items.append(
            {
                "id": f"ev-{ev.id}",
                "lane": "Security Events",
                "category": ev.event_type,
                "title": f"{ev.event_type}: {ev.action}",
                "severity": ev.severity,
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                "source_ip": ev.source_ip,
                "details": {
                    "event_id": ev.id,
                    "username": ev.username,
                    "outcome": ev.outcome,
                    "raw_payload": ev.raw_payload,
                },
            }
        )

    for det in detections:
        items.append(
            {
                "id": f"det-{det.id}",
                "lane": "Detections",
                "category": det.detector_type,
                "title": det.rule_name or f"{det.detector_type} detection",
                "severity": det.severity,
                "timestamp": det.created_at.isoformat() if det.created_at else None,
                "source_ip": incident.source_ip,
                "details": {
                    "detection_id": det.id,
                    "event_id": det.event_id,
                    "score": det.score,
                    "is_malicious": det.is_malicious,
                    "details": det.details,
                },
            }
        )

    items.append(
        {
            "id": f"inc-{incident.id}",
            "lane": "Incident Updates",
            "category": "incident.created",
            "title": incident.title,
            "severity": incident.severity,
            "timestamp": incident.created_at.isoformat() if incident.created_at else None,
            "source_ip": incident.source_ip,
            "details": {
                "incident_id": incident.id,
                "status": incident.status,
                "score": incident.score,
                "details": incident.details,
            },
        }
    )

    for au in audits:
        items.append(
            {
                "id": f"au-{au.id}",
                "lane": "Incident Updates",
                "category": au.event_type,
                "title": au.event_type,
                "severity": "info",
                "timestamp": au.created_at.isoformat() if au.created_at else None,
                "source_ip": incident.source_ip,
                "details": {
                    "actor": au.actor,
                    "sequence_no": au.sequence_no,
                    "event_hash": au.event_hash,
                    "payload": au.payload,
                },
            }
        )

    for act in actions:
        items.append(
            {
                "id": f"act-{act.id}",
                "lane": "Response Actions",
                "category": act.status,
                "title": act.action,
                "severity": act.risk,
                "timestamp": act.created_at.isoformat() if act.created_at else None,
                "source_ip": incident.source_ip,
                "details": {
                    "action_id": act.id,
                    "status": act.status,
                    "proposed_by": act.proposed_by,
                    "approved_by": act.approved_by,
                    "rationale": act.rationale,
                },
            }
        )

    items.sort(key=lambda x: x["timestamp"] or "")
    geo_ips = [classify_ip(ip) for ip in sorted(seen_ips)]

    return {
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "source_ip": incident.source_ip,
        },
        "lanes": ["Security Events", "Detections", "Incident Updates", "Response Actions"],
        "items": items,
        "geo_ips": geo_ips,
    }


def _serialize_ai_report(row: AIIncidentReport) -> dict[str, Any]:
    return {
        "id": row.id,
        "incident_id": row.incident_id,
        "provider": row.provider,
        "model": row.model,
        "report_data": row.report_data,
        "created_by": row.created_by,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@geo_timeline_router.get("/incidents/{incident_id}/ai-report")
def get_latest_ai_report(
    incident_id: str,
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    if not db.get(Incident, incident_id):
        raise HTTPException(404, "Incident not found")
    row = db.scalar(
        select(AIIncidentReport)
        .where(AIIncidentReport.incident_id == incident_id)
        .order_by(AIIncidentReport.created_at.desc())
    )
    return _serialize_ai_report(row) if row else None


@geo_timeline_router.post("/incidents/{incident_id}/ai-report", status_code=201)
def create_ai_report(
    incident_id: str,
    db: Session = Depends(get_db),
    op=Depends(require_roles("analyst", "admin")),
):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    try:
        row = generate_ai_report(db, incident, op.operator_id)
    except RuntimeError as exc:
        raise HTTPException(502, str(exc))
    return _serialize_ai_report(row)
