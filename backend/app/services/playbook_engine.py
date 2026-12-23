from datetime import datetime, timezone
from typing import Any
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models.entities import DetectionResult, Incident, PlaybookExecution
from app.services.audit import append_audit

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "ssh_brute_force": {
        "id": "ssh_brute_force",
        "name": "SSH Brute-Force Response",
        "description": "Contain high-rate SSH authentication bursts from a single source IP.",
        "risk": "medium",
        "requires_approval": True,
        "trigger_conditions": ["event_type == ssh_auth", "ssh_brute_force_burst or score >= 0.70"],
        "expected_verification": "Simulated blocklist entry verified and subsequent SSH attempts intercepted.",
        "steps": [
            {"step_no": 1, "action": "snapshot_ssh_telemetry", "title": "Snapshot recent SSH auth failures (simulated)"},
            {"step_no": 2, "action": "add_simulated_blocklist", "title": "Add source IP to simulated blocklist"},
            {"step_no": 3, "action": "verify_containment", "title": "Verify simulated containment & ledger integrity"},
        ],
    },
    "suspicious_login": {
        "id": "suspicious_login",
        "name": "Suspicious Login Response",
        "description": "Investigate anomalous or privileged-account login activity.",
        "risk": "medium",
        "requires_approval": True,
        "trigger_conditions": ["privileged_account_target", "anomalous login score >= 0.55"],
        "expected_verification": "Simulated session flagged and MFA challenge recorded.",
        "steps": [
            {"step_no": 1, "action": "correlate_login_context", "title": "Correlate source IP & user login history (simulated)"},
            {"step_no": 2, "action": "flag_session_review", "title": "Flag active session for analyst review (simulated)"},
            {"step_no": 3, "action": "verify_mfa_policy", "title": "Verify simulated MFA enforcement policy"},
        ],
    },
    "repeated_failed_auth": {
        "id": "repeated_failed_auth",
        "name": "Repeated Failed Authentication Response",
        "description": "Throttle and monitor repeated failed authentication attempts.",
        "risk": "low",
        "requires_approval": False,
        "trigger_conditions": ["ssh_repeated_failures", "failure_ratio >= 0.5"],
        "expected_verification": "Simulated rate-limit policy applied and verified.",
        "steps": [
            {"step_no": 1, "action": "collect_failure_counts", "title": "Aggregate 5m failure counts (simulated)"},
            {"step_no": 2, "action": "apply_simulated_throttle", "title": "Apply simulated auth rate-limit"},
            {"step_no": 3, "action": "verify_throttle", "title": "Verify simulated rate-limit active"},
        ],
    },
    "potential_compromised_account": {
        "id": "potential_compromised_account",
        "name": "Potential Compromised Account Response",
        "description": "Contain suspected account takeover or post-auth privilege escalation.",
        "risk": "high",
        "requires_approval": True,
        "trigger_conditions": ["high_risk_action or severity in {high, critical}", "score >= 0.80"],
        "expected_verification": "Simulated credential rotation & account quarantine verified.",
        "steps": [
            {"step_no": 1, "action": "preserve_account_audit", "title": "Preserve account audit trail (simulated)"},
            {"step_no": 2, "action": "simulate_token_revocation", "title": "Simulate session & token revocation"},
            {"step_no": 3, "action": "simulate_account_quarantine", "title": "Simulate temporary account quarantine"},
            {"step_no": 4, "action": "verify_quarantine_state", "title": "Verify simulated quarantine & audit hash"},
        ],
    },
}


def list_playbooks() -> list[dict[str, Any]]:
    return list(PLAYBOOKS.values())


def recommend_playbooks(db: Session, incident: Incident) -> list[dict[str, Any]]:
    detections = db.scalars(
        select(DetectionResult).where(DetectionResult.incident_id == incident.id)
    ).all()
    rules = {d.rule_name for d in detections if d.rule_name}
    title_l = (incident.title or "").lower()

    recs: list[dict[str, Any]] = []
    for pb in PLAYBOOKS.values():
        score = 0.0
        reasons: list[str] = []
        pid = pb["id"]

        if pid == "ssh_brute_force" and ("ssh" in title_l or "ssh_brute_force_burst" in rules):
            score += 0.85
            reasons.append("Matched SSH brute-force telemetry/rule")
        if pid == "suspicious_login" and ("privileged_account_target" in rules or "login" in title_l):
            score += 0.75
            reasons.append("Matched privileged/suspicious login indicators")
        if pid == "repeated_failed_auth" and ("ssh_repeated_failures" in rules or incident.score >= 0.45):
            score += 0.65
            reasons.append("Matched repeated authentication failures")
        if pid == "potential_compromised_account" and (
            incident.severity in {"high", "critical"} or incident.score >= 0.80
        ):
            score += 0.90
            reasons.append(f"High/critical incident severity ({incident.severity}, score={incident.score})")

        if score > 0:
            recs.append({**pb, "match_score": round(score, 2), "match_reasons": reasons})

    recs.sort(key=lambda x: x["match_score"], reverse=True)
    return recs


def propose_playbook(
    db: Session, incident: Incident, playbook_id: str, operator_id: str
) -> PlaybookExecution:
    pb = PLAYBOOKS.get(playbook_id)
    if not pb:
        raise KeyError(f"Unknown playbook: {playbook_id}")

    status = "pending_approval" if pb["requires_approval"] else "approved"
    row = PlaybookExecution(
        playbook_id=pb["id"],
        playbook_name=pb["name"],
        incident_id=incident.id,
        status=status,
        risk=pb["risk"],
        requires_approval=pb["requires_approval"],
        current_step=0,
        total_steps=len(pb["steps"]),
        step_results=[],
        proposed_by=operator_id,
        approved_by=None if pb["requires_approval"] else operator_id,
    )
    db.add(row)
    db.flush()
    append_audit(
        db,
        incident.id,
        operator_id,
        "playbook.proposed",
        {"execution_id": row.id, "playbook_id": pb["id"], "requires_approval": pb["requires_approval"]},
    )
    db.commit()
    db.refresh(row)
    return row


def approve_playbook(db: Session, execution: PlaybookExecution, operator_id: str) -> PlaybookExecution:
    if execution.requires_approval and execution.proposed_by == operator_id:
        raise ValueError("Two-person rule: proposer cannot approve their own playbook execution")
    if execution.status != "pending_approval":
        raise ValueError("Playbook execution is not awaiting approval")

    execution.status = "approved"
    execution.approved_by = operator_id
    append_audit(
        db,
        execution.incident_id,
        operator_id,
        "playbook.approved",
        {"execution_id": execution.id, "playbook_id": execution.playbook_id},
    )
    db.commit()
    db.refresh(execution)
    return execution


def execute_playbook(db: Session, execution: PlaybookExecution, operator_id: str) -> PlaybookExecution:
    if execution.status != "approved":
        raise ValueError("Playbook execution must be approved before running")

    pb = PLAYBOOKS[execution.playbook_id]
    execution.status = "running"
    execution.started_at = datetime.now(timezone.utc)
    results: list[dict[str, Any]] = []

    for step in pb["steps"]:
        ts = datetime.now(timezone.utc).isoformat()
        results.append(
            {
                "step_no": step["step_no"],
                "action": step["action"],
                "title": step["title"],
                "status": "completed",
                "verification": f"SIMULATION ONLY: {step['title']} verified.",
                "timestamp": ts,
                "error": None,
            }
        )
        execution.current_step = step["step_no"]

    execution.step_results = results
    execution.status = "completed"
    execution.completed_at = datetime.now(timezone.utc)

    append_audit(
        db,
        execution.incident_id,
        operator_id,
        "playbook.executed",
        {
            "execution_id": execution.id,
            "playbook_id": execution.playbook_id,
            "steps_completed": execution.current_step,
            "simulation_only": True,
            "verification": pb["expected_verification"],
        },
    )
    db.commit()
    db.refresh(execution)
    return execution
