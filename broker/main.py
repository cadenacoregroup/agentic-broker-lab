"""The Broker: the runtime authorization layer.
Verify requester -> decide (policy intersection) -> mint (short-lived, scoped) -> audit.

Tokens carry the task_basis and txn claims of the Internet-Draft
draft-cadena-oauth-task-basis-00. Section numbers in comments are sections of
that draft. The paper (v1.0, section 7.5) called the claim initiated_by; see
the README."""
import json, os, sys, time, uuid
import jwt
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from common.config import (IDP_SECRET, IDP_ISSUER, BROKER_SECRET, BROKER_ISSUER,
                           ERP_AUDIENCE, AUDIT_LOG)
from broker.policy import evaluate

app = FastAPI(title="Cadena Broker (Phase 0)")
PENDING: dict = {}  # grant_request_id -> context awaiting human approval
TASKS: dict = {}    # txn -> task record (section 4.1)

class TaskDeclaration(BaseModel):
    # What the agent asks for. It carries no task identifier and no task_basis:
    # the broker assigns the first (section 3.3) and determines the second
    # (section 4.2). A value a client states about its own task is never used
    # (section 4.4), so a declaration with any other field is refused.
    model_config = ConfigDict(extra="forbid")
    task_class: str
    params: dict = {}

def _validate_identity(token: str, expected_type: str) -> str:
    try:
        claims = jwt.decode(token, IDP_SECRET, algorithms=["HS256"], issuer=IDP_ISSUER)
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"invalid {expected_type} token: {e}")
    if claims.get("typ") != expected_type:
        raise HTTPException(401, f"expected a {expected_type} token")
    return claims["sub"]

def _audit(event: str, **fields):
    os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "event": event, **fields}) + "\n")

def _determine_task_basis(agent: str) -> str:
    # Section 4.2. Called only after the requester has been authenticated.
    # Phase 0 has no step in which a person interacts with the broker
    # (4.2.1) and no scheduler identity (4.2.2), so the conditions for
    # "human" and "schedule" are never met and the value is "agent" (4.2.3).
    # There is no default, and "human" is never asserted for lack of
    # another value (4.3).
    return "agent"

def _create_task(task_basis: str, agent: str, delegator: str,
                 task_class: str, scope: list) -> str:
    # Section 4.1: assign a task identifier, record the value, the task
    # authority and the time. The identifier is never reused (3.3).
    txn = uuid.uuid4().hex
    TASKS[txn] = {"txn": txn, "task_basis": task_basis,
                  "task_authority": {"task_class": task_class, "scope": scope,
                                     "delegator": delegator, "agent": agent},
                  "created_at": int(time.time())}
    return txn

def _mint(txn: str, ttl: int) -> dict:
    task = TASKS[txn]
    auth = task["task_authority"]
    now = int(time.time())
    jti = uuid.uuid4().hex
    token = jwt.encode(
        {"iss": BROKER_ISSUER, "aud": ERP_AUDIENCE,
         "sub": auth["delegator"],          # the person (RFC 8693 4.1; Appendix A)
         "act": {"sub": auth["agent"]},     # the acting software (RFC 8693 4.1)
         "client_id": auth["agent"],        # RFC 9068 2.2
         "jti": jti,
         "scope": " ".join(auth["scope"]),
         "txn": txn,                        # section 3.3
         "task_basis": task["task_basis"],  # section 3.1
         "iat": now, "exp": now + ttl},
        BROKER_SECRET, algorithm="HS256")
    _audit("granted", txn=txn, task_basis=task["task_basis"],
           task_class=auth["task_class"], delegator=auth["delegator"],
           agent=auth["agent"], scope=auth["scope"], ttl=ttl, jti=jti)
    return {"access_token": token, "expires_in": ttl, "scope": auth["scope"]}

@app.post("/grant")
def grant(decl: TaskDeclaration,
          authorization: str = Header(...),        # agent identity token
          x_delegation: str = Header(...)):        # delegating user's token
    agent = _validate_identity(authorization.removeprefix("Bearer "), "agent")
    delegator = _validate_identity(x_delegation, "user")
    task_basis = _determine_task_basis(agent)

    d = evaluate(agent, delegator, decl.task_class)
    if d["decision"] == "deny":
        # A denied request creates no task, so there is no txn. The value the
        # broker determined is still recorded (section 8).
        _audit("denied", txn=None, task_basis=task_basis,
               task_class=decl.task_class, delegator=delegator, agent=agent,
               reason=d["reason"])
        raise HTTPException(403, d["reason"])

    txn = _create_task(task_basis, agent, delegator, decl.task_class, d["scope"])

    if d["approval_required"]:
        # The task exists from here; its token is issued when the request is
        # released, under the same txn.
        rid = str(uuid.uuid4())[:8]
        PENDING[rid] = {"txn": txn, "ttl": d["ttl"]}
        _audit("pending_approval", grant_request_id=rid, txn=txn,
               task_basis=task_basis, task_class=decl.task_class,
               delegator=delegator, agent=agent, scope=d["scope"])
        return {"status": "pending_approval", "grant_request_id": rid,
                "approver": delegator}

    return _mint(txn, d["ttl"])

@app.post("/approve/{rid}")
def approve(rid: str, x_approver: str = Header(...)):
    approver = _validate_identity(x_approver, "user")
    ctx = PENDING.pop(rid, None)
    if ctx is None:
        raise HTTPException(404, "no such pending grant")
    task = TASKS[ctx["txn"]]
    if approver != task["task_authority"]["delegator"]:
        PENDING[rid] = ctx
        raise HTTPException(403, "only the delegating human can approve")
    # Releasing the request does not change the value: the approver is
    # identified by a token, which is not a human interaction (section 4.2.1).
    _audit("approved", grant_request_id=rid, approver=approver,
           txn=ctx["txn"], task_basis=task["task_basis"],
           task_class=task["task_authority"]["task_class"])
    return _mint(ctx["txn"], ctx["ttl"])
