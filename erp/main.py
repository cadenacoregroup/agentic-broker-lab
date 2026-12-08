"""Mock ERP: the protected resource. Accepts ONLY broker-minted tokens —
never raw IdP tokens. Deliberately dumb: validate, check scope, serve fakes.

It reads task_basis as draft-cadena-oauth-task-basis-01 section 6 says, and
uses it only to refuse (section 6.1). Section numbers in comments are
sections of that draft unless they say "paper"."""
import json, math, os, sys, threading, time
from typing import Annotated
import jwt
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import (http_exception_handler,
                                        request_validation_exception_handler)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from common.config import (BROKER_SECRET, BROKER_ISSUER, ERP_AUDIENCE, AUDIT_LOG,
                           TASK_BASIS_TRUSTED_ISSUERS)

app = FastAPI(title="Mock ERP")
KNOWN_VALUES = {"human", "schedule", "agent"}
USED: set = set()   # jti of tokens already spent on a posting
LOCK = threading.Lock()

class Refused(HTTPException):
    """A refusal that has already been written to the audit log."""

def task_basis(claims: dict):
    """The value as the resource may use it (section 6): only from an issuer
    it trusts to assert this claim, only together with txn, and only one of
    the values it knows. Anything else is None, which no rule treats as
    "human"."""
    if claims.get("iss") not in TASK_BASIS_TRUSTED_ISSUERS or "txn" not in claims:
        return None
    value = claims.get("task_basis")
    return value if value in KNOWN_VALUES else None

def details(claims: dict, task_class: str) -> dict:
    """The approved details for this kind of work (RFC 9396), or {}."""
    for d in claims.get("authorization_details") or []:
        if d.get("type") == task_class:
            return {k: v for k, v in d.items() if k != "type"}
    return {}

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

def _refuse(status: int, reason: str, path: str, claims: dict = None):
    _audit("denied", path, claims, reason=reason, status=status)
    raise Refused(status, reason)

@app.exception_handler(StarletteHTTPException)
async def _record_refusal(request: Request, exc: StarletteHTTPException):
    # Refusals not already recorded (an unknown path, for example).
    if not isinstance(exc, Refused):
        _audit("denied", request.url.path, reason=exc.detail, status=exc.status_code)
    return await http_exception_handler(request, exc)

@app.exception_handler(Exception)
async def _record_error(request: Request, exc: Exception):
    _audit("denied", request.url.path, status=500,
           reason=f"internal error: {type(exc).__name__}")
    return JSONResponse({"detail": "internal error"}, status_code=500)

@app.exception_handler(RequestValidationError)
async def _record_invalid(request: Request, exc: RequestValidationError):
    _audit("denied", request.url.path, status=422,
           reason="; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
                            for e in exc.errors()))
    return await request_validation_exception_handler(request, exc)

# Broker tokens name the person in "sub" and the acting software in "act"
# (RFC 8693 section 4.1).
def _require(token_header: str, needed_scope: str, path: str) -> dict:
    try:
        claims = jwt.decode(token_header.removeprefix("Bearer "), BROKER_SECRET,
                            algorithms=["HS256"], audience=ERP_AUDIENCE,
                            issuer=BROKER_ISSUER,
                            options={"require": ["exp", "sub", "act", "jti", "scope"]})
    except jwt.PyJWTError as e:
        _refuse(401, f"invalid broker token: {e}", path)
    if needed_scope not in claims.get("scope", "").split():
        _refuse(403, f"scope '{needed_scope}' not granted "
                     f"(token has: '{claims.get('scope')}')", path, claims)
    return claims

class LedgerEntry(BaseModel):
    # Strict: no booleans, no strings for numbers, no NaN or infinity.
    model_config = ConfigDict(extra="forbid")
    account: StrictStr
    amount: Annotated[float, Field(strict=True, allow_inf_nan=False)]

def _same_amount(approved, posted: float) -> bool:
    return (isinstance(approved, (int, float)) and not isinstance(approved, bool)
            and math.isfinite(approved) and float(approved) == posted)

@app.get("/invoices")
def invoices(quarter: str = "Q2", authorization: str = Header(...)):
    c = _require(authorization, "erp/invoices:read", "/invoices")
    approved = details(c, "invoice_analysis")
    if "quarter" in approved and approved["quarter"] != quarter:
        _refuse(403, f"task is for quarter {approved['quarter']}", "/invoices", c)
    _audit("allowed", "/invoices", c)
    return {"quarter": quarter,
            "invoices": [{"id": "INV-1001", "amount": 12500.00},
                         {"id": "INV-1002", "amount": 8300.50}],
            "served_to": {"agent": c["act"]["sub"], "on_behalf_of": c["sub"],
                          "txn": c.get("txn"), "task_basis": task_basis(c)}}

@app.post("/ledger", status_code=201)
async def ledger(request: Request, authorization: str = Header(...)):
    # The token is checked before the body, so every decision about a valid
    # token is recorded with its value and txn (section 8).
    c = _require(authorization, "erp/ledger:post", "/ledger")
    try:
        entry = LedgerEntry.model_validate_json(await request.body())
    except ValidationError as e:
        _refuse(422, "; ".join(f"{'.'.join(str(p) for p in x['loc'])}: {x['msg']}"
                               for x in e.errors()), "/ledger", c)
    # The one rule that uses the value. It only refuses what the scope would
    # otherwise allow (section 6.1): a posting cannot be undone, so it is
    # refused unless the task is "human". "human" is not approval of this
    # posting; the approval the ERP requires is checked next (section 6.2,
    # first example; section 3.2).
    if task_basis(c) != "human":
        _refuse(403, "ledger posting needs task_basis 'human'", "/ledger", c)
    # The approval covers one posting: this account, this amount, once
    # (paper section 7.2).
    approved = details(c, "ledger_posting")
    if approved.get("account") != entry.account or not _same_amount(approved.get("amount"), entry.amount):
        _refuse(403, f"posting differs from the approved one ({approved})", "/ledger", c)
    with LOCK:
        if c["jti"] in USED:
            _refuse(403, "this approval has already been used", "/ledger", c)
        USED.add(c["jti"])
    _audit("allowed", "/ledger", c)
    return {"posted": entry.model_dump(),
            "by": {"agent": c["act"]["sub"], "on_behalf_of": c["sub"],
                   "txn": c.get("txn"), "task_basis": task_basis(c)}}

@app.get("/payroll")
def payroll(authorization: str = Header(...)):
    _require(authorization, "erp/payroll:read", "/payroll")   # no task profile grants this
    return {"never": "reached"}
