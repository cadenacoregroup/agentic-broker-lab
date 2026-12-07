"""The Broker: the runtime authorization layer.
Verify requester -> decide (policy intersection) -> mint (short-lived, scoped) -> audit.

Tokens carry the task_basis and txn claims of the Internet-Draft
draft-cadena-oauth-task-basis-00. Section numbers in comments are sections of
that draft. The paper (v1.0, section 7.5) called the claim initiated_by; see
the README."""
import json, os, sys, time, uuid
from typing import List, Optional
import jwt
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from common.config import (IDP_SECRET, IDP_ISSUER, BROKER_SECRET, BROKER_ISSUER,
                           ERP_AUDIENCE, AUDIT_LOG)
from broker.policy import evaluate, task_max_age, is_scheduler

app = FastAPI(title="Cadena Broker (Phase 0)")
PENDING: dict = {}  # grant_request_id -> request held for the person
TASKS: dict = {}    # txn -> task record (section 4.1)
HOLD_SECONDS = 600  # a held request that nobody releases in time is dropped

class TaskDeclaration(BaseModel):
    # What the agent asks for. It carries no task identifier and no task_basis:
    # the broker assigns the first (section 3.3) and determines the second
    # (section 4.2). A value a client states about its own task is never used
    # (section 4.4), so a declaration with any other field is refused.
    # `interact` asks the broker to hold the request until the person signs in
    # at the broker; it does not set the value.
    model_config = ConfigDict(extra="forbid")
    task_class: str
    params: dict = {}
    interact: bool = False

class ExchangeRequest(BaseModel):
    # Token exchange (RFC 8693, simplified): another agent presents a token of
    # a task and asks for a token of its own.
    model_config = ConfigDict(extra="forbid")
    subject_token: str
    task_class: str
    scope: Optional[List[str]] = None

def _decode_identity(token: str, expected_type: str) -> dict:
    try:
        claims = jwt.decode(token, IDP_SECRET, algorithms=["HS256"], issuer=IDP_ISSUER)
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"invalid {expected_type} token: {e}")
    if claims.get("typ") != expected_type:
        raise HTTPException(401, f"expected a {expected_type} token")
    return claims

def _validate_identity(token: str, expected_type: str) -> str:
    return _decode_identity(token, expected_type)["sub"]

def _audit(event: str, **fields):
    os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "event": event, **fields}) + "\n")

def _determine_task_basis(requester: str, human_interaction: bool) -> str:
    # Section 4.2. Called only after the requester has been authenticated,
    # for a request that creates a task. There is no default, and "human" is
    # never asserted for lack of another value (4.3).
    if human_interaction:          # 4.2.1: the broker completed it itself
        return "human"
    if is_scheduler(requester):    # 4.2.2: the requester is a scheduler
        return "schedule"
    return "agent"                 # 4.2.3

def _create_task(task_basis: str, agent: str, delegator: str, task_class: str,
                 scope: list, auth_time: Optional[int] = None) -> str:
    # Section 4.1: assign a task identifier, record the value, the task
    # authority and the time. The identifier is never reused (3.3).
    if task_basis == "human" and task_max_age(task_class) is None:
        raise HTTPException(500, f"no maximum task age for '{task_class}' (4.5)")
    txn = uuid.uuid4().hex
    TASKS[txn] = {"txn": txn, "task_basis": task_basis,
                  "task_authority": {"task_class": task_class, "scope": scope,
                                     "delegator": delegator, "agent": agent},
                  "created_at": int(time.time()), "auth_time": auth_time}
    return txn

def _mint(txn: str, client: str, scope: list, act: dict, exp: int,
          via: str = "grant", continuation: bool = False) -> dict:
    task = TASKS[txn]
    now = int(time.time())
    jti = uuid.uuid4().hex
    claims = {"iss": BROKER_ISSUER, "aud": ERP_AUDIENCE,
              "sub": task["task_authority"]["delegator"],  # the person (RFC 8693 4.1)
              "act": act,                                  # acting software, nested per hop
              "client_id": client,                         # RFC 9068 2.2
              "jti": jti,
              "scope": " ".join(scope),
              "txn": txn,                                  # section 3.3
              "task_basis": task["task_basis"],            # section 3.1
              "iat": now, "exp": exp}
    if task["auth_time"] is not None:
        claims["auth_time"] = task["auth_time"]            # section 4.2.1
    token = jwt.encode(claims, BROKER_SECRET, algorithm="HS256")
    _audit("granted", txn=txn, task_basis=task["task_basis"],
           task_class=task["task_authority"]["task_class"],
           delegator=claims["sub"], agent=client, act=act, scope=scope,
           ttl=exp - now, jti=jti, via=via, continuation=continuation)
    return {"access_token": token, "expires_in": exp - now, "scope": scope}

@app.post("/grant")
def grant(decl: TaskDeclaration,
          authorization: str = Header(...),        # agent identity token
          x_delegation: str = Header(...)):        # delegating user's token
    agent = _validate_identity(authorization.removeprefix("Bearer "), "agent")
    delegator = _validate_identity(x_delegation, "user")

    d = evaluate(agent, delegator, decl.task_class)
    if d["decision"] == "deny":
        # A denied request creates no task, so there is no txn. The value the
        # broker would have determined is still recorded (section 8).
        _audit("denied", txn=None,
               task_basis=_determine_task_basis(agent, human_interaction=False),
               task_class=decl.task_class, delegator=delegator, agent=agent,
               reason=d["reason"])
        raise HTTPException(403, d["reason"])

    if d["approval_required"] or decl.interact:
        # Held until the delegating person signs in at the broker for this
        # request. The task is created when the person releases it, so the
        # approval is part of creating the task (section 3.2). Until then no
        # value is determined (section 8).
        rid = str(uuid.uuid4())[:8]
        PENDING[rid] = {"agent": agent, "delegator": delegator,
                        "task_class": decl.task_class, "params": decl.params,
                        "scope": d["scope"], "ttl": d["ttl"],
                        "held_at": int(time.time()), "released": None}
        _audit("pending_approval", grant_request_id=rid, txn=None,
               task_basis=None, task_class=decl.task_class,
               delegator=delegator, agent=agent, scope=d["scope"])
        return {"status": "pending_approval", "grant_request_id": rid,
                "approver": delegator, "approve_at": f"/approve/{rid}"}

    txn = _create_task(_determine_task_basis(agent, human_interaction=False),
                       agent, delegator, decl.task_class, d["scope"])
    return _mint(txn, agent, d["scope"], {"sub": agent},
                 int(time.time()) + d["ttl"])

def _held(rid: str) -> dict:
    ctx = PENDING.get(rid)
    if ctx is None:
        raise HTTPException(404, "no such pending grant")
    if int(time.time()) - ctx["held_at"] > HOLD_SECONDS:
        PENDING.pop(rid, None)
        raise HTTPException(404, "pending grant expired")
    return ctx

def _shown(ctx: dict) -> dict:
    # What the person is asked to approve.
    return {"task_class": ctx["task_class"], "params": ctx["params"],
            "scope": ctx["scope"], "agent": ctx["agent"],
            "on_behalf_of": ctx["delegator"]}

@app.get("/approve/{rid}")
def show(rid: str):
    return _shown(_held(rid))

@app.post("/approve/{rid}")
def approve(rid: str, x_approver: str = Header(...)):
    # The person signs in for this request and approves it. A token that
    # merely names the person is not a human interaction (section 4.2.1); the
    # broker needs a sign-in made for this request (nonce) after it started
    # (auth_time).
    ctx = _held(rid)
    if ctx["released"] is not None:
        raise HTTPException(409, "already approved")
    claims = _decode_identity(x_approver, "user")
    if claims["sub"] != ctx["delegator"]:
        raise HTTPException(403, "only the delegating human can approve")
    if claims.get("nonce") != rid:
        raise HTTPException(401, "not a sign-in for this request")
    auth_time = claims.get("auth_time")
    if not isinstance(auth_time, int) or auth_time < ctx["held_at"]:
        raise HTTPException(401, "sign-in is older than the request")
    txn = _create_task(_determine_task_basis(ctx["agent"], human_interaction=True),
                       ctx["agent"], ctx["delegator"], ctx["task_class"],
                       ctx["scope"], auth_time=auth_time)
    ctx["released"] = txn
    _audit("approved", grant_request_id=rid, approver=claims["sub"], txn=txn,
           task_basis=TASKS[txn]["task_basis"], task_class=ctx["task_class"],
           shown=_shown(ctx))
    return {"status": "approved", "grant_request_id": rid}

@app.post("/grant/{rid}/token")
def collect(rid: str, authorization: str = Header(...)):
    # The agent collects the token after the person approved. The token goes
    # to the agent that asked, once; the approver never receives it.
    agent = _validate_identity(authorization.removeprefix("Bearer "), "agent")
    ctx = _held(rid)
    if agent != ctx["agent"]:
        raise HTTPException(403, "not the requesting agent")
    if ctx["released"] is None:
        raise HTTPException(400, "authorization_pending")
    PENDING.pop(rid)
    return _mint(ctx["released"], agent, ctx["scope"], {"sub": agent},
                 int(time.time()) + ctx["ttl"])

@app.post("/exchange")
def exchange(req: ExchangeRequest, authorization: str = Header(...)):
    requester = _validate_identity(authorization.removeprefix("Bearer "), "agent")
    try:
        subject = jwt.decode(req.subject_token, BROKER_SECRET, algorithms=["HS256"],
                             audience=ERP_AUDIENCE, issuer=BROKER_ISSUER)
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"invalid subject token: {e}")
    delegator = subject["sub"]
    new_basis = _determine_task_basis(requester, human_interaction=False)

    def deny(reason):
        _audit("denied", txn=None, task_basis=new_basis, task_class=req.task_class,
               delegator=delegator, agent=requester, reason=reason, via="exchange")
        raise HTTPException(403, reason)

    # Each hop's grant is the intersection for the requesting agent.
    d = evaluate(requester, delegator, req.task_class)
    if d["decision"] == "deny":
        deny(d["reason"])
    if d["approval_required"]:
        deny(f"task class '{req.task_class}' needs approval; request it at /grant")
    requested = req.scope if req.scope is not None else d["scope"]
    if not requested or not set(requested) <= set(d["scope"]):
        deny("requested scope outside this agent's grant")

    # Test for continuation (section 5.1). An exchange involves no human
    # interaction and carries no trigger evidence, so condition 5 reduces to
    # "the requester is not a scheduler".
    task = TASKS.get(subject.get("txn")) if "task_basis" in subject else None
    now = int(time.time())
    max_age = task_max_age(task["task_authority"]["task_class"]) if task else None
    continuation = (
        task is not None                                                   # 1, 2
        and max_age is not None and now - task["created_at"] <= max_age    # 3
        and req.task_class == task["task_authority"]["task_class"]         # 4
        and delegator == task["task_authority"]["delegator"]
        and set(requested) <= set(task["task_authority"]["scope"])
        and set(requested) <= set(subject["scope"].split())
        and not is_scheduler(requester))                                   # 5

    if continuation:
        # Section 5.2: same txn, value copied. The new actor is nested over
        # the previous ones (RFC 8693 4.1). Scope and lifetime only narrow.
        return _mint(task["txn"], requester, sorted(requested),
                     {"sub": requester, "act": subject["act"]},
                     min(now + d["ttl"], subject["exp"]),
                     via="exchange", continuation=True)

    # Section 5.4: a new task. The presented token's value is not evidence for
    # it. Without a human interaction the value cannot be "human" (5.5).
    txn = _create_task(new_basis, requester, delegator, req.task_class,
                       sorted(requested))
    return _mint(txn, requester, sorted(requested), {"sub": requester},
                 now + d["ttl"], via="exchange", continuation=False)
