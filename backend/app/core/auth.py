import hashlib, json
from dataclasses import dataclass
from fastapi import Header, HTTPException
from app.core.config import settings

@dataclass
class Operator:
    operator_id: str
    role: str
    name: str
    api_key: str

DEMO_OPERATORS = [
    Operator("op-analyst-01", "analyst", "Alice", "demo-alice-key-2026"),
    Operator("op-approver-01", "approver", "Bob", "demo-bob-key-2026"),
    Operator("op-approver-02", "approver", "Dave", "demo-dave-key-2026"),
    Operator("op-admin-01", "admin", "Charlie", "demo-charlie-key-2026"),
]

def _configured():
    try:
        raw = json.loads(settings.operator_credentials)
        return {x["key_sha256"]: Operator(x["operator_id"], x["role"], x.get("name", x["operator_id"]), "") for x in raw}
    except Exception: return {}

def current_operator(x_operator_key: str | None = Header(default=None)) -> Operator:
    if not x_operator_key: raise HTTPException(401, "Operator key required")
    digest = hashlib.sha256(x_operator_key.encode()).hexdigest()
    configured = _configured()
    if digest in configured: return configured[digest]
    if settings.demo_mode:
        for op in DEMO_OPERATORS:
            if hashlib.sha256(op.api_key.encode()).hexdigest() == digest: return op
    raise HTTPException(401, "Invalid operator key")

def require_roles(*roles):
    def dependency(operator: Operator = __import__('fastapi').Depends(current_operator)):
        if operator.role not in roles: raise HTTPException(403, "Insufficient role")
        return operator
    return dependency
