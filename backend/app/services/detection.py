from datetime import datetime, timedelta, timezone
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from app.models.entities import NormalizedEvent, DetectionResult, Incident
from app.services.audit import append_audit

HIGH_RISK_ACTIONS = {
    "privilege_escalation",
    "malware_exec",
    "data_exfiltration",
    "sql_injection",
    "credential_dump",
}

SUSPICIOUS_USERNAMES = {"root", "admin", "administrator", "postgres", "sa"}


def _severity_from_score(score: float) -> str:
    if score >= 0.85:
        return "critical"
    if score >= 0.70:
        return "high"
    if score >= 0.45:
        return "medium"
    return "low"


def run_rule_detection(event: NormalizedEvent, recent_failures: int) -> tuple[float, str | None, dict]:
    """Rule-based detection for normalized security events."""
    score = 0.0
    matched_rules: list[str] = []

    if event.action in HIGH_RISK_ACTIONS:
        score = max(score, 0.90)
        matched_rules.append(f"high_risk_action:{event.action}")

    if event.event_type == "ssh_auth" and event.outcome == "failure":
        if recent_failures >= 10:
            score = max(score, 0.85)
            matched_rules.append("ssh_brute_force_burst")
        elif recent_failures >= 5:
            score = max(score, 0.65)
            matched_rules.append("ssh_repeated_failures")
        if (event.username or "").lower() in SUSPICIOUS_USERNAMES:
            score = min(1.0, score + 0.15)
            matched_rules.append("privileged_account_target")

    if event.severity in {"high", "critical"}:
        score = max(score, 0.80 if event.severity == "high" else 0.95)
        matched_rules.append(f"event_severity:{event.severity}")

    rule_name = matched_rules[0] if matched_rules else None
    return round(score, 4), rule_name, {"matched_rules": matched_rules}


def run_ml_detection(event: NormalizedEvent, recent_total: int, recent_failures: int) -> tuple[float, dict]:
    """Statistical / ML-style anomaly scoring based on recent telemetry baseline."""
    failure_ratio = (recent_failures / recent_total) if recent_total > 0 else 0.0
    rate_factor = min(1.0, recent_total / 25.0)
    severity_weight = {"info": 0.05, "low": 0.15, "medium": 0.40, "high": 0.70, "critical": 0.90}.get(
        event.severity, 0.10
    )

    ml_score = 0.45 * failure_ratio + 0.30 * rate_factor + 0.25 * severity_weight
    if event.outcome == "failure":
        ml_score = min(1.0, ml_score + 0.10)

    return round(ml_score, 4), {
        "recent_total_5m": recent_total,
        "recent_failures_5m": recent_failures,
        "failure_ratio": round(failure_ratio, 4),
    }


def evaluate_event(
    db: Session, event: NormalizedEvent, actor: str = "detection-orchestrator"
) -> tuple[DetectionResult, Incident | None]:
    """Run rule-based and ML detection on a normalized event, persist DetectionResult, and create Incident if needed."""
    window_start = datetime.now(timezone.utc) - timedelta(minutes=5)

    recent_total = db.scalar(
        select(func.count(NormalizedEvent.id)).where(
            NormalizedEvent.source_ip == event.source_ip,
            NormalizedEvent.timestamp >= window_start,
        )
    ) or 0

    recent_failures = db.scalar(
        select(func.count(NormalizedEvent.id)).where(
            NormalizedEvent.source_ip == event.source_ip,
            NormalizedEvent.outcome == "failure",
            NormalizedEvent.timestamp >= window_start,
        )
    ) or 0

    rule_score, rule_name, rule_details = run_rule_detection(event, recent_failures)
    ml_score, ml_details = run_ml_detection(event, recent_total, recent_failures)

    combined_score = round(max(rule_score, 0.55 * rule_score + 0.45 * ml_score), 4)
    severity = _severity_from_score(combined_score)
    is_malicious = combined_score >= 0.65 or event.severity in {"high", "critical"}

    incident: Incident | None = None
    if is_malicious:
        existing = db.scalar(
            select(Incident)
            .where(
                Incident.source_ip == event.source_ip,
                Incident.status == "open",
                Incident.created_at >= window_start,
            )
            .order_by(Incident.created_at.desc())
        )
        if existing:
            if combined_score > existing.score:
                existing.score = combined_score
                existing.severity = severity
            incident = existing
        else:
            title = f"Live {event.event_type.replace('_', ' ')} anomaly ({event.action})"
            incident = Incident(
                title=title,
                severity=severity,
                status="open",
                score=combined_score,
                source_ip=event.source_ip,
                details=f"Detected by hybrid orchestrator (rule={rule_name or 'none'}, ml_score={ml_score}).",
            )
            db.add(incident)
            db.flush()
            append_audit(
                db,
                incident.id,
                actor,
                "incident.detected",
                {
                    "event_id": event.id,
                    "event_type": event.event_type,
                    "rule_name": rule_name,
                    "score": combined_score,
                    "ml_score": ml_score,
                },
            )

    detection = DetectionResult(
        event_id=event.id,
        incident_id=incident.id if incident else None,
        detector_type="hybrid",
        rule_name=rule_name,
        score=combined_score,
        severity=severity,
        is_malicious=is_malicious,
        details={"rules": rule_details, "ml": ml_details, "ml_score": ml_score, "rule_score": rule_score},
    )
    db.add(detection)
    db.flush()
    return detection, incident
