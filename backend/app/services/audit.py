import hashlib, json
from sqlalchemy import select, func
from app.models.entities import AuditEvent

def append_audit(db, incident_id: str, actor: str, event_type: str, payload: dict):
    previous = db.scalar(select(AuditEvent).where(AuditEvent.incident_id == incident_id).order_by(AuditEvent.sequence_no.desc()).limit(1))
    sequence_no = (db.scalar(select(func.max(AuditEvent.sequence_no)).where(AuditEvent.incident_id == incident_id)) or 0) + 1
    previous_hash = previous.event_hash if previous else "0" * 64
    canonical = json.dumps({"incident_id":incident_id,"actor":actor,"event_type":event_type,"payload":payload,"previous_hash":previous_hash}, sort_keys=True, separators=(",",":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    row = AuditEvent(incident_id=incident_id, actor=actor, event_type=event_type, payload=payload, previous_hash=previous_hash, event_hash=digest, sequence_no=sequence_no)
    db.add(row); db.flush(); return row

def verify_chain(events):
    previous = "0" * 64
    for e in events:
        canonical = json.dumps({"incident_id":e.incident_id,"actor":e.actor,"event_type":e.event_type,"payload":e.payload,"previous_hash":previous}, sort_keys=True, separators=(",",":"))
        if e.previous_hash != previous or hashlib.sha256(canonical.encode()).hexdigest() != e.event_hash: return False
        previous = e.event_hash
    return True
