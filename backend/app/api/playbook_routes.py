from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.auth import current_operator, require_roles
from app.core.db import get_db
from app.models.entities import Incident, PlaybookExecution
from app.services.playbook_engine import (
    approve_playbook,
    execute_playbook,
    list_playbooks,
    propose_playbook,
    recommend_playbooks,
)

playbook_router = APIRouter()


def _serialize_execution(row: PlaybookExecution) -> dict[str, Any]:
    return {
        "id": row.id,
        "playbook_id": row.playbook_id,
        "playbook_name": row.playbook_name,
        "incident_id": row.incident_id,
        "status": row.status,
        "risk": row.risk,
        "requires_approval": row.requires_approval,
        "current_step": row.current_step,
        "total_steps": row.total_steps,
        "step_results": row.step_results,
        "proposed_by": row.proposed_by,
        "approved_by": row.approved_by,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@playbook_router.get("/playbooks")
def get_playbooks(op=Depends(current_operator)):
    return list_playbooks()


@playbook_router.get("/incidents/{incident_id}/playbooks/recommended")
def get_recommended_playbooks(
    incident_id: str,
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    return recommend_playbooks(db, incident)


@playbook_router.get("/playbooks/executions")
def list_executions(
    incident_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    stmt = select(PlaybookExecution).order_by(PlaybookExecution.created_at.desc()).limit(100)
    if incident_id:
        stmt = stmt.where(PlaybookExecution.incident_id == incident_id)
    rows = db.scalars(stmt).all()
    return [_serialize_execution(r) for r in rows]


@playbook_router.post("/incidents/{incident_id}/playbooks/{playbook_id}/propose", status_code=201)
def propose_playbook_route(
    incident_id: str,
    playbook_id: str,
    db: Session = Depends(get_db),
    op=Depends(require_roles("analyst", "admin")),
):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    try:
        row = propose_playbook(db, incident, playbook_id, op.operator_id)
    except KeyError as exc:
        raise HTTPException(404, str(exc))
    return _serialize_execution(row)


@playbook_router.post("/playbooks/executions/{execution_id}/approve")
def approve_playbook_route(
    execution_id: str,
    db: Session = Depends(get_db),
    op=Depends(require_roles("approver", "admin")),
):
    row = db.get(PlaybookExecution, execution_id)
    if not row:
        raise HTTPException(404, "Playbook execution not found")
    try:
        updated = approve_playbook(db, row, op.operator_id)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return _serialize_execution(updated)


@playbook_router.post("/playbooks/executions/{execution_id}/execute")
def execute_playbook_route(
    execution_id: str,
    db: Session = Depends(get_db),
    op=Depends(require_roles("approver", "admin")),
):
    row = db.get(PlaybookExecution, execution_id)
    if not row:
        raise HTTPException(404, "Playbook execution not found")
    try:
        updated = execute_playbook(db, row, op.operator_id)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return _serialize_execution(updated)
