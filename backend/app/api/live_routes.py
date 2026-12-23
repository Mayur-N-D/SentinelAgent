import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from app.core.auth import DEMO_OPERATORS, current_operator, require_roles
from app.core.db import get_db
from app.models.entities import DetectionResult, Incident, NormalizedEvent
from app.services.detection import evaluate_event
from app.services.simulator import live_simulator
from app.services.stream import broadcaster, format_sse

live_router = APIRouter()


class NormalizedEventIn(BaseModel):
    event_type: str = Field(min_length=2, max_length=64)
    source_ip: str = Field(min_length=3, max_length=64)
    username: str | None = Field(default=None, max_length=100)
    action: str = Field(min_length=2, max_length=100)
    outcome: str = Field(default="info", pattern="^(success|failure|blocked|info)$")
    severity: str = Field(default="info", pattern="^(info|low|medium|high|critical)$")
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime | None = None


def _serialize_event(ev: NormalizedEvent, det: DetectionResult | None = None) -> dict[str, Any]:
    return {
        "id": ev.id,
        "event_type": ev.event_type,
        "source_ip": ev.source_ip,
        "username": ev.username,
        "action": ev.action,
        "outcome": ev.outcome,
        "severity": ev.severity,
        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
        "is_malicious": det.is_malicious if det else False,
        "detection_score": det.score if det else 0.0,
        "incident_id": det.incident_id if det else None,
    }


@live_router.post("/events/ingest", status_code=201)
def ingest_event(
    body: NormalizedEventIn,
    db: Session = Depends(get_db),
    op=Depends(require_roles("analyst", "admin")),
):
    ev = NormalizedEvent(
        event_type=body.event_type,
        source_ip=body.source_ip,
        username=body.username,
        action=body.action,
        outcome=body.outcome,
        severity=body.severity,
        raw_payload=body.raw_payload,
        timestamp=body.timestamp or datetime.now(timezone.utc),
    )
    db.add(ev)
    db.flush()

    detection, incident = evaluate_event(db, ev, actor=op.operator_id)
    db.commit()
    db.refresh(ev)
    db.refresh(detection)

    event_payload = _serialize_event(ev, detection)
    broadcaster.publish("event.ingested", event_payload)

    if incident is not None:
        broadcaster.publish(
            "incident.detected",
            {
                "id": incident.id,
                "title": incident.title,
                "severity": incident.severity,
                "status": incident.status,
                "score": incident.score,
                "source_ip": incident.source_ip,
                "created_at": incident.created_at.isoformat() if incident.created_at else None,
            },
        )

    return {
        "event_id": ev.id,
        "detection_id": detection.id,
        "is_malicious": detection.is_malicious,
        "score": detection.score,
        "severity": detection.severity,
        "incident_id": incident.id if incident else None,
    }


@live_router.get("/events")
def list_events(
    minutes: int | None = Query(default=None, ge=1, le=10080),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    stmt = select(NormalizedEvent).order_by(NormalizedEvent.timestamp.desc()).limit(limit)
    if minutes is not None:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        stmt = stmt.where(NormalizedEvent.timestamp >= cutoff)
    if severity:
        stmt = stmt.where(NormalizedEvent.severity == severity)
    rows = db.scalars(stmt).all()

    event_ids = [r.id for r in rows]
    det_map: dict[str, DetectionResult] = {}
    if event_ids:
        dets = db.scalars(select(DetectionResult).where(DetectionResult.event_id.in_(event_ids))).all()
        det_map = {d.event_id: d for d in dets}

    return [_serialize_event(r, det_map.get(r.id)) for r in rows]


@live_router.get("/events/stats")
def event_stats(
    minutes: int = Query(default=60, ge=1, le=10080),
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    total_events = db.scalar(
        select(func.count(NormalizedEvent.id)).where(NormalizedEvent.timestamp >= cutoff)
    ) or 0
    malicious_events = db.scalar(
        select(func.count(DetectionResult.id)).where(
            DetectionResult.created_at >= cutoff, DetectionResult.is_malicious.is_(True)
        )
    ) or 0
    incidents_created = db.scalar(
        select(func.count(Incident.id)).where(Incident.created_at >= cutoff)
    ) or 0

    sev_rows = db.execute(
        select(NormalizedEvent.severity, func.count(NormalizedEvent.id))
        .where(NormalizedEvent.timestamp >= cutoff)
        .group_by(NormalizedEvent.severity)
    ).all()
    by_severity = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    for sev, cnt in sev_rows:
        by_severity[sev] = cnt

    type_rows = db.execute(
        select(NormalizedEvent.event_type, func.count(NormalizedEvent.id))
        .where(NormalizedEvent.timestamp >= cutoff)
        .group_by(NormalizedEvent.event_type)
    ).all()
    by_event_type = {t: c for t, c in type_rows}

    return {
        "window_minutes": minutes,
        "total_events": total_events,
        "malicious_events": malicious_events,
        "incidents_created": incidents_created,
        "events_per_minute": round(total_events / minutes, 2),
        "by_severity": by_severity,
        "by_event_type": by_event_type,
    }


def _resolve_stream_operator(request: Request, api_key: str | None) -> str:
    key = api_key or request.headers.get("X-Operator-Key")
    if not key:
        raise HTTPException(401, "Missing operator credentials")
    for op in DEMO_OPERATORS:
        if op.api_key == key:
            return op.operator_id
    raise HTTPException(403, "Invalid operator key")


@live_router.get("/stream/events")
async def stream_events(request: Request, api_key: str | None = Query(default=None)):
    operator_id = _resolve_stream_operator(request, api_key)
    queue = broadcaster.subscribe()

    async def event_generator():
        try:
            yield format_sse("connected", {"operator_id": operator_id, "status": "connected"})
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield format_sse(msg["event"], msg["data"])
                except asyncio.TimeoutError:
                    yield format_sse("heartbeat", {"ts": datetime.now(timezone.utc).isoformat()})
        finally:
            broadcaster.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


class SimulationStartIn(BaseModel):
    interval_seconds: float = Field(default=1.0, ge=0.2, le=10.0)


@live_router.post("/demo/simulation/start")
async def start_simulation(
    body: SimulationStartIn = SimulationStartIn(),
    op=Depends(require_roles("analyst", "admin")),
):
    started = await live_simulator.start(op.operator_id, interval_seconds=body.interval_seconds)
    if not started:
        raise HTTPException(409, "Live simulation is already running")
    return live_simulator.status()


@live_router.post("/demo/simulation/stop")
async def stop_simulation(op=Depends(require_roles("analyst", "admin"))):
    return await live_simulator.stop()


@live_router.get("/demo/simulation/status")
def simulation_status(op=Depends(current_operator)):
    return live_simulator.status()
