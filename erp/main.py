"""Mock ERP: the protected resource. Accepts ONLY broker-minted tokens —
never raw IdP tokens. Deliberately dumb: validate, check scope, serve fakes.

It reads task_basis as draft-cadena-oauth-task-basis-00 section 6 says, and
uses it only to refuse (section 6.1). Section numbers in comments are
sections of that draft."""
import json, os, sys, time
import jwt
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from common.config import BROKER_SECRET, BROKER_ISSUER, ERP_AUDIENCE, AUDIT_LOG

app = FastAPI(title="Mock ERP")
KNOWN_VALUES = {"human", "schedule", "agent"}

def task_basis(claims: dict):
    """The value as the resource may use it (section 6): only together with
    txn, and only one of the values it knows. Anything else is None, which no
    rule treats as "human"."""
    if "txn" not in claims:
        return None
    value = claims.get("task_basis")
    return value if value in KNOWN_VALUES else None

def _audit(decision: str, path: str, claims: dict = None, **fields):
    # Section 8: the resource records the value and the task identifier with
    # each access decision.
    c = claims or {}
    os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "event": f"resource_{decision}", "source": "erp",
                            "path": path, "txn": c.get("txn"),
                            "task_basis": c.get("task_basis"),
                            "delegator": c.get("sub"),
                            "agent": (c.get("act") or {}).get("sub"),
                            **fields}) + "\n")

# Broker tokens name the person in "sub" and the acting software in "act"
# (RFC 8693 section 4.1).
def _require(token_header: str, needed_scope: str, path: str) -> dict:
    try:
        claims = jwt.decode(token_header.removeprefix("Bearer "), BROKER_SECRET,
                            algorithms=["HS256"], audience=ERP_AUDIENCE,
                            issuer=BROKER_ISSUER)
    except jwt.PyJWTError as e:
        _audit("denied", path, reason=f"invalid broker token: {e}")
        raise HTTPException(401, f"invalid broker token: {e}")
    if needed_scope not in claims.get("scope", "").split():
        reason = (f"scope '{needed_scope}' not granted "
                  f"(token has: '{claims.get('scope')}')")
        _audit("denied", path, claims, reason=reason)
        raise HTTPException(403, reason)
    return claims

class LedgerEntry(BaseModel):
    account: str
    amount: float

@app.get("/invoices")
def invoices(quarter: str = "Q2", authorization: str = Header(...)):
    c = _require(authorization, "erp/invoices:read", "/invoices")
    _audit("allowed", "/invoices", c)
    return {"quarter": quarter,
            "invoices": [{"id": "INV-1001", "amount": 12500.00},
                         {"id": "INV-1002", "amount": 8300.50}],
            "served_to": {"agent": c["act"]["sub"], "on_behalf_of": c["sub"],
                          "txn": c.get("txn"), "task_basis": task_basis(c)}}

@app.post("/ledger", status_code=201)
def ledger(entry: LedgerEntry, authorization: str = Header(...)):
    c = _require(authorization, "erp/ledger:post", "/ledger")
    # The one rule that uses the value. It only refuses what the scope would
    # otherwise allow (section 6.1): a posting cannot be undone, so it needs
    # a task that a person took part in creating (example in section 6.2).
    if task_basis(c) != "human":
        reason = "ledger posting needs task_basis 'human'"
        _audit("denied", "/ledger", c, reason=reason)
        raise HTTPException(403, reason)
    _audit("allowed", "/ledger", c)
    return {"posted": entry.model_dump(),
            "by": {"agent": c["act"]["sub"], "on_behalf_of": c["sub"],
                   "txn": c.get("txn"), "task_basis": task_basis(c)}}

@app.get("/payroll")
def payroll(authorization: str = Header(...)):
    _require(authorization, "erp/payroll:read", "/payroll")   # no task profile grants this
    return {"never": "reached"}
