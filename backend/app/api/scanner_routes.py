from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import current_operator, require_roles
from app.core.db import get_db
from app.models.entities import AuditEvent, NetworkScan
from app.services.audit import verify_chain
from app.services.network_scanner import (
    ScanValidationError,
    ScannerUnavailableError,
    create_scan_record,
    get_scanner_status,
    run_scan_job,
    serialize_scan,
)

scanner_router = APIRouter()


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str = Field(min_length=1, max_length=120)
    profile: str = Field(default="quick", min_length=1, max_length=40)


@scanner_router.get("/scanner/config")
def scanner_config(op=Depends(current_operator)):
    return get_scanner_status()


@scanner_router.post("/scanner/scans", status_code=202)
def start_scan(
    body: ScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    op=Depends(require_roles("analyst", "admin")),
):
    try:
        scan, profile, is_ipv6, exe_path = create_scan_record(
            db,
            target=body.target,
            profile_id=body.profile,
            operator_id=op.operator_id,
        )
    except ScanValidationError as exc:
        raise HTTPException(400, str(exc))
    except ScannerUnavailableError as exc:
        raise HTTPException(503, str(exc))

    background_tasks.add_task(run_scan_job, scan.id, profile, is_ipv6, exe_path, op.operator_id)
    return serialize_scan(scan)


@scanner_router.get("/scanner/scans")
def list_scans(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    rows = db.scalars(
        select(NetworkScan).order_by(NetworkScan.created_at.desc()).limit(limit)
    ).all()
    return [serialize_scan(row) for row in rows]


@scanner_router.get("/scanner/scans/{scan_id}")
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    row = db.get(NetworkScan, scan_id)
    if not row:
        raise HTTPException(404, "Scan not found")
    return serialize_scan(row)


@scanner_router.get("/scanner/scans/{scan_id}/audit")
def scan_audit(
    scan_id: str,
    db: Session = Depends(get_db),
    op=Depends(current_operator),
):
    if not db.get(NetworkScan, scan_id):
        raise HTTPException(404, "Scan not found")
    rows = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.incident_id == scan_id)
        .order_by(AuditEvent.sequence_no)
    ).all()
    return {
        "valid": verify_chain(rows),
        "events": [
            {
                "id": x.id,
                "actor": x.actor,
                "event_type": x.event_type,
                "payload": x.payload,
                "hash": x.event_hash,
                "created_at": x.created_at,
            }
            for x in rows
        ],
    }
