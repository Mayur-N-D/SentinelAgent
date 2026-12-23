import asyncio
import random
from datetime import datetime, timezone
from typing import Any

from app.core.db import SessionLocal
from app.models.entities import NormalizedEvent
from app.services.detection import evaluate_event
from app.services.stream import broadcaster

NORMAL_EVENTS = [
    {"event_type": "ssh_auth", "action": "login_attempt", "outcome": "success", "severity": "info"},
    {"event_type": "http_request", "action": "api_call", "outcome": "success", "severity": "info"},
    {"event_type": "process_exec", "action": "cron_job", "outcome": "success", "severity": "low"},
]

ATTACK_EVENTS = [
    {"event_type": "ssh_auth", "action": "login_attempt", "outcome": "failure", "severity": "medium", "username": "root"},
    {"event_type": "process_exec", "action": "privilege_escalation", "outcome": "blocked", "severity": "high", "username": "www-data"},
    {"event_type": "network_conn", "action": "data_exfiltration", "outcome": "failure", "severity": "critical", "username": "svc_backup"},
    {"event_type": "http_request", "action": "sql_injection", "outcome": "blocked", "severity": "high", "username": "anonymous"},
]

IPS = ["192.0.2.10", "198.51.100.24", "203.0.113.44", "198.51.100.99"]


class LiveSimulator:
    """Manages a single background asyncio task that continuously ingests synthetic events."""

    def __init__(self) -> None:
        self._task: asyncio.Task[None] | None = None
        self.running: bool = False
        self.events_generated: int = 0
        self.incidents_created: int = 0
        self.started_at: str | None = None
        self.interval_seconds: float = 1.0

    def status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "events_generated": self.events_generated,
            "incidents_created": self.incidents_created,
            "started_at": self.started_at,
            "interval_seconds": self.interval_seconds,
        }

    async def start(self, operator_id: str, interval_seconds: float = 1.0) -> bool:
        if self.running and self._task and not self._task.done():
            return False
        self.running = True
        self.events_generated = 0
        self.incidents_created = 0
        self.interval_seconds = interval_seconds
        self.started_at = datetime.now(timezone.utc).isoformat()
        self._task = asyncio.create_task(self._run_loop(operator_id))
        return True

    async def stop(self) -> dict[str, Any]:
        self.running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        return self.status()

    async def _run_loop(self, operator_id: str) -> None:
        try:
            while self.running:
                self._emit_one(operator_id)
                await asyncio.sleep(self.interval_seconds)
        except asyncio.CancelledError:
            self.running = False
            raise
        finally:
            self.running = False

    def _emit_one(self, operator_id: str) -> None:
        is_attack = random.random() < 0.35
        template = random.choice(ATTACK_EVENTS if is_attack else NORMAL_EVENTS)
        db = SessionLocal()
        try:
            ev = NormalizedEvent(
                event_type=template["event_type"],
                source_ip=random.choice(IPS),
                username=template.get("username") or f"user{random.randint(1, 6)}",
                action=template["action"],
                outcome=template["outcome"],
                severity=template["severity"],
                raw_payload={"simulator": True, "live": True, "seq": self.events_generated + 1},
                timestamp=datetime.now(timezone.utc),
            )
            db.add(ev)
            db.flush()

            detection, incident = evaluate_event(db, ev, actor=operator_id)
            db.commit()
            db.refresh(ev)
            db.refresh(detection)

            self.events_generated += 1
            if incident is not None:
                self.incidents_created += 1

            broadcaster.publish(
                "event.ingested",
                {
                    "id": ev.id,
                    "event_type": ev.event_type,
                    "source_ip": ev.source_ip,
                    "username": ev.username,
                    "action": ev.action,
                    "outcome": ev.outcome,
                    "severity": ev.severity,
                    "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                    "is_malicious": detection.is_malicious,
                    "detection_score": detection.score,
                    "incident_id": detection.incident_id,
                },
            )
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
        finally:
            db.close()


live_simulator = LiveSimulator()
