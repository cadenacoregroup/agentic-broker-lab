"""The Broker: the runtime authorization layer.
Verify requester -> decide (policy intersection) -> mint (short-lived, scoped) -> audit.

Tokens carry the task_basis and txn claims of the Internet-Draft
draft-cadena-oauth-task-basis-00. Section numbers in comments are sections of
that draft unless they say "paper". The paper (v1.0, section 7.5) called the
claim initiated_by; see the README."""
import json, math, os, sys, threading, time, uuid
from typing import List, Optional
import jwt
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import (http_exception_handler,
                                        request_validation_exception_handler)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from common.config import (IDP_SECRET, IDP_ISSUER, BROKER_SECRET, BROKER_ISSUER,
                           ERP_AUDIENCE, AUDIT_LOG)
from broker.policy import (evaluate, task_max_age, is_scheduler, check_params,
                           requires_approval, policy_version)

app = FastAPI(title="Cadena Broker (Phase 0)")
PENDING: dict = {}  # grant_request_id -> request held for the person
TASKS: dict = {}    # txn -> task record (section 4.1)
LOCK = threading.Lock()  # guards check-and-set on PENDING
HOLD_SECONDS = 600  # a held request that nobody releases in time is dropped
MAX_ACTORS = 3      # longest actor chain the broker will mint (paper section 6.3)
REQUIRED = {"require": ["exp", "iat", "iss", "sub"]}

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

class Denied(HTTPException):
    """A refusal that has already been written to the audit log."""

def _json_safe(v):
    # Audit lines stay valid JSON even when a request carried NaN or infinity.
    if isinstance(v, float) and not math.isfinite(v):
        return repr(v)
    if isinstance(v, dict):
        return {k: _json_safe(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_json_safe(x) for x in v]
    return v

def _audit(event: str, **fields):
    # Every line names the policy version that was in force (paper 8.2).
    os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
    line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": event, "policy_version": policy_version(), **fields}
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps(_json_safe(line), allow_nan=False) + "\n")

def _refuse(status: int, reason: str, **who):
    # A refusal after the caller is known: recorded with who it was and, where
    # one exists, the task and its value (section 8).
    who.setdefault("txn", None)
    who.setdefault("task_basis", None)
    _audit("rejected", status=status, reason=reason, **who)
    raise Denied(status, reason)

# Every request the broker refuses is recorded (paper 8.2, function 6),
# including refusals before any identity is known. No value is determined
# for those (section 4.3).
@app.exception_handler(StarletteHTTPException)
async def _record_refusal(request: Request, exc: StarletteHTTPException):
    if not isinstance(exc, Denied):
        _audit("rejected", status=exc.status_code, path=request.url.path,
               reason=exc.detail, txn=None, task_basis=None)
    return await http_exception_handler(request, exc)

@app.exception_handler(RequestValidationError)
async def _record_invalid(request: Request, exc: RequestValidationError):
    _audit("rejected", status=422, path=request.url.path,
           reason="; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
                            for e in exc.errors()),
           txn=None, task_basis=None)
    return await request_validation_exception_handler(request, exc)

@app.exception_handler(Exception)
async def _record_error(request: Request, exc: Exception):
    _audit("rejected", status=500, path=request.url.path,
           reason=f"internal error: {type(exc).__name__}", txn=None, task_basis=None)
    return JSONResponse({"detail": "internal error"}, status_code=500)

def _decode_identity(token: str, expected_type: str) -> dict:
    try:
        claims = jwt.decode(token, IDP_SECRET, algorithms=["HS256"],
                            issuer=IDP_ISSUER, options=REQUIRED)
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"invalid {expected_type} token: {e}")
    if claims.get("typ") != expected_type:
        raise HTTPException(401, f"expected a {expected_type} token")
    return claims

def _validate_identity(token: str, expected_type: str) -> str:
    return _decode_identity(token, expected_type)["sub"]

def _determine_task_basis(requester: str, human_interaction: bool) -> str:
    # Section 4.2. Called only after the requester has been authenticated,
    # for a request that creates a task. There is no default, and "human" is
    # never asserted for lack of another value (4.3).
    if human_interaction:          # 4.2.1: the broker completed it itself
        return "human"
    if is_scheduler(requester):    # 4.2.2: the requester is a scheduler
        return "schedule"
    return "agent"                 # 4.2.3

def _details(task_class: str, params: dict) -> list:
    # What the task may do within its scope (RFC 9396). The type is set last
    # so a param cannot replace it.
    return [{**params, "type": task_class}] if params else []

def _create_task(task_basis: str, agent: str, delegator: str, task_class: str,
                 scope: list, details: list, auth_time: Optional[int] = None,
                 parent: Optional[dict] = None) -> str:
    # Section 4.1: assign a task identifier, record the value, the task
    # authority and the time. The identifier is never reused (3.3). The
    # details are part of the task authority and travel in every token of
    # the task, so the resource can hold the task to them.
    if task_basis == "human" and task_max_age(task_class) is None:
        raise HTTPException(500, f"no maximum task age for '{task_class}' (4.5)")
    txn = uuid.uuid4().hex
    TASKS[txn] = {"txn": txn, "task_basis": task_basis,
                  "task_authority": {"task_class": task_class, "scope": scope,
                                     "details": details,
                                     "delegator": delegator, "agent": agent},
                  "created_at": int(time.time()), "auth_time": auth_time,
                  "parent": parent}
    return txn

def _depth(act: dict) -> int:
    n = 0
    while act:
        n, act = n + 1, act.get("act")
    return n

def _mint(txn: str, client: str, scope: list, act: dict, exp: int,
          via: str = "grant", continuation: bool = False) -> dict:
    task = TASKS[txn]
    auth = task["task_authority"]
    now = int(time.time())
    jti = uuid.uuid4().hex
    claims = {"iss": BROKER_ISSUER, "aud": ERP_AUDIENCE,
              "sub": auth["delegator"],                    # the person (RFC 8693 4.1)
              "act": act,                                  # acting software, nested per hop
              "client_id": client,                         # RFC 9068 2.2
              "jti": jti,
              "scope": " ".join(scope),
              "txn": txn,                                  # section 3.3
              "task_basis": task["task_basis"],            # section 3.1
              "iat": now, "exp": exp}
    if auth["details"]:
        claims["authorization_details"] = auth["details"]  # RFC 9396
    if task["auth_time"] is not None:
        claims["auth_time"] = task["auth_time"]            # section 4.2.1
    token = jwt.encode(claims, BROKER_SECRET, algorithm="HS256")
    _audit("granted", txn=txn, task_basis=task["task_basis"],
           task_class=auth["task_class"], details=auth["details"],
           delegator=claims["sub"], agent=client, act=act, scope=scope,
           ttl=exp - now, jti=jti, via=via, continuation=continuation,
           parent=task["parent"])
    return {"access_token": token, "expires_in": exp - now, "scope": scope}

def _expiry(*caps: int, **who) -> int:
    # The earliest of the caps; a grant that would already be expired is
    # refused before any task is created.
    exp = min(caps)
    if exp <= int(time.time()):
        _refuse(401, "the delegation behind this grant has expired", **who)
    return exp

def _decide(agent: str, delegator: str, task_class: str, params: dict) -> dict:
    d = evaluate(agent, delegator, task_class)
    if d["decision"] == "allow":
        reason = check_params(task_class, params)
        if reason:
            d = {"decision": "deny", "reason": reason}
    return d

@app.post("/grant")
def grant(decl: TaskDeclaration,
          authorization: str = Header(...),        # agent identity token
          x_delegation: str = Header(...)):        # delegating user's token
    agent = _validate_identity(authorization.removeprefix("Bearer "), "agent")
    try:
        delegation = _decode_identity(x_delegation, "user")
    except HTTPException as e:
        _refuse(e.status_code, e.detail, path="/grant", agent=agent)
    delegator = delegation["sub"]
    held = requires_approval(decl.task_class) or decl.interact

    d = _decide(agent, delegator, decl.task_class, decl.params)
    if d["decision"] == "deny":
        # A denied request creates no task, so there is no txn. The value is
        # the one the broker would have determined; for a request it would
        # have held for the person, it determined none (section 8).
        _audit("denied", txn=None,
               task_basis=None if held else _determine_task_basis(agent, False),
               task_class=decl.task_class, params=decl.params,
               delegator=delegator, agent=agent, reason=d["reason"])
        raise Denied(403, d["reason"])

    if held:
        # Held until the delegating person signs in at the broker for this
        # request. The task is created when the person releases it, so the
        # approval is part of creating the task (section 3.2). Until then no
        # value is determined (section 8).
        with LOCK:
            rid = uuid.uuid4().hex
            PENDING[rid] = {"agent": agent, "delegator": delegator,
                            "task_class": decl.task_class, "params": decl.params,
                            "scope": d["scope"], "ttl": d["ttl"],
                            "held_at": int(time.time()),
                            "delegation_exp": delegation["exp"],
                            "shown_to": None, "released": None}
        _audit("pending_approval", grant_request_id=rid, txn=None,
               task_basis=None, task_class=decl.task_class, params=decl.params,
               delegator=delegator, agent=agent, scope=d["scope"])
        return {"status": "pending_approval", "grant_request_id": rid,
                "approver": delegator, "approve_at": f"/approve/{rid}"}

    # The grant cannot outlive the delegation that justified it (paper 6.3).
    exp = _expiry(int(time.time()) + d["ttl"], delegation["exp"], path="/grant", agent=agent)
    txn = _create_task(_determine_task_basis(agent, human_interaction=False),
                       agent, delegator, decl.task_class, d["scope"],
                       _details(decl.task_class, decl.params))
    return _mint(txn, agent, d["scope"], {"sub": agent}, exp)

def _held(rid: str, **who) -> dict:
    ctx = PENDING.get(rid)
    if ctx is None:
        _refuse(404, "no such pending grant", grant_request_id=rid, **who)
    now = int(time.time())
    if now - ctx["held_at"] > HOLD_SECONDS or now >= ctx["delegation_exp"]:
        PENDING.pop(rid, None)
        _refuse(404, "pending grant expired", grant_request_id=rid, **who)
    return ctx

def _recheck(rid: str, ctx: dict, txn: Optional[str], basis: Optional[str]) -> int:
    # The request was decided when it was held. Decide again under the
    # policy in force now; it may only stay the same or narrow. Returns the
    # lifetime to use.
    d = _decide(ctx["agent"], ctx["delegator"], ctx["task_class"], ctx["params"])
    if d["decision"] == "allow" and not set(ctx["scope"]) <= set(d["scope"]):
        d = {"decision": "deny", "reason": "policy no longer grants the held scope"}
    if d["decision"] == "deny":
        PENDING.pop(rid, None)
        _audit("denied", grant_request_id=rid, txn=txn, task_basis=basis,
               task_class=ctx["task_class"], params=ctx["params"],
               delegator=ctx["delegator"], agent=ctx["agent"], reason=d["reason"])
        raise Denied(403, d["reason"])
    return min(ctx["ttl"], d["ttl"])

def _person_signed_in(rid: str, token: str) -> tuple:
    # A token that merely names the person is not a human interaction
    # (section 4.2.1). The broker needs a sign-in made for this request
    # (nonce) after it started (auth_time), by the delegating person. The
    # sign-in is checked before anything about the request is revealed.
    claims = _decode_identity(token, "user")
    if claims.get("nonce") != rid:
        _refuse(401, "not a sign-in for this request", path=f"/approve/{rid}",
                approver=claims["sub"])
    ctx = _held(rid, path=f"/approve/{rid}", approver=claims["sub"])
    if claims["sub"] != ctx["delegator"]:
        _refuse(403, "only the delegating human can approve", path=f"/approve/{rid}",
                approver=claims["sub"], grant_request_id=rid)
    auth_time = claims.get("auth_time")
    if not isinstance(auth_time, int) or auth_time < ctx["held_at"]:
        _refuse(401, "sign-in is older than the request", path=f"/approve/{rid}",
                approver=claims["sub"], grant_request_id=rid)
    return claims, ctx

def _shown(ctx: dict) -> dict:
    # What the person is shown, and what the record says they were shown.
    return {"task_class": ctx["task_class"], "params": ctx["params"],
            "scope": ctx["scope"], "agent": ctx["agent"],
            "on_behalf_of": ctx["delegator"]}

@app.get("/approve/{rid}")
def show(rid: str, x_approver: str = Header(...)):
    # Only the delegating person, signed in for this request, sees it. The
    # broker remembers that it showed it, so the approval can record exactly
    # what was displayed (paper 7.2).
    claims, ctx = _person_signed_in(rid, x_approver)
    ctx["shown_to"] = claims["sub"]
    return _shown(ctx)

@app.post("/approve/{rid}")
def approve(rid: str, x_approver: str = Header(...)):
    claims, ctx = _person_signed_in(rid, x_approver)
    who = {"path": f"/approve/{rid}", "approver": claims["sub"], "grant_request_id": rid}
    with LOCK:
        if ctx["released"] is not None:
            _refuse(409, "already approved", **who)
        if ctx["shown_to"] != claims["sub"]:
            _refuse(409, "open the request before approving it", **who)
        ttl = _recheck(rid, ctx, None, None)
        txn = _create_task(_determine_task_basis(ctx["agent"], human_interaction=True),
                           ctx["agent"], ctx["delegator"], ctx["task_class"],
                           ctx["scope"], _details(ctx["task_class"], ctx["params"]),
                           auth_time=claims["auth_time"])
        ctx["released"], ctx["ttl"] = txn, ttl
        _audit("approved", grant_request_id=rid, approver=claims["sub"], txn=txn,
               task_basis=TASKS[txn]["task_basis"], task_class=ctx["task_class"],
               shown=_shown(ctx))
    return {"status": "approved", "grant_request_id": rid}

@app.post("/grant/{rid}/token")
def collect(rid: str, authorization: str = Header(...)):
    # The agent collects the token after the person approved. The token goes
    # to the agent that asked, once; the approver never receives it.
    agent = _validate_identity(authorization.removeprefix("Bearer "), "agent")
    who = {"path": f"/grant/{rid}/token", "agent": agent}
    with LOCK:
        ctx = _held(rid, **who)
        who["grant_request_id"] = rid
        if agent != ctx["agent"]:
            _refuse(403, "not the requesting agent", **who)
        if ctx["released"] is None:
            # Not a refusal: the agent is polling (RFC 8628 style).
            _audit("collect_pending", txn=None, task_basis=None, **who)
            raise Denied(400, "authorization_pending")
        txn = ctx["released"]
        ttl = _recheck(rid, ctx, txn, TASKS[txn]["task_basis"])
        PENDING.pop(rid, None)
    exp = _expiry(int(time.time()) + ttl, ctx["delegation_exp"], **who)
    return _mint(txn, agent, ctx["scope"], {"sub": agent}, exp)

@app.post("/exchange")
def exchange(req: ExchangeRequest, authorization: str = Header(...)):
    requester = _validate_identity(authorization.removeprefix("Bearer "), "agent")
    try:
        subject = jwt.decode(req.subject_token, BROKER_SECRET, algorithms=["HS256"],
                             audience=ERP_AUDIENCE, issuer=BROKER_ISSUER,
                             options={"require": ["exp", "sub", "scope", "act", "jti"]})
    except jwt.PyJWTError as e:
        _refuse(401, f"invalid subject token: {e}", path="/exchange", agent=requester)
    delegator = subject["sub"]
    task = TASKS.get(subject.get("txn")) if "task_basis" in subject else None
    parent = {"txn": subject.get("txn"), "jti": subject["jti"]}

    def deny(reason, txn=None, basis=_determine_task_basis(requester, False)):
        _audit("denied", txn=txn, task_basis=basis, task_class=req.task_class,
               delegator=delegator, agent=requester, reason=reason,
               via="exchange", parent=parent)
        raise Denied(403, reason)

    # Each hop's grant is the intersection for the requesting agent with
    # what the presented token carries (paper 6.3, invariant 1). An exchange
    # never widens scope, even when it starts a new task.
    d = evaluate(requester, delegator, req.task_class)
    if d["decision"] == "deny":
        deny(d["reason"])
    if d["approval_required"]:
        deny(f"task class '{req.task_class}' needs approval; request it at /grant")
    requested = req.scope if req.scope is not None else d["scope"]
    if not requested or not set(requested) <= set(d["scope"]):
        deny("requested scope outside this agent's grant")
    if not set(requested) <= set(subject["scope"].split()):
        deny("requested scope outside the presented token")
    requested = sorted(requested)

    # The new actor is nested over the previous ones on every path (RFC 8693
    # 4.1; paper 6.3, invariant 3), and the chain has a declared maximum.
    act = {"sub": requester, "act": subject["act"]}
    now = int(time.time())
    exp = _expiry(now + d["ttl"], subject["exp"],     # lifetime only narrows
                  path="/exchange", agent=requester)

    # Test for continuation (section 5.1). An exchange involves no human
    # interaction and carries no trigger evidence, so condition 5 reduces to
    # "the requester is not a scheduler".
    max_age = task_max_age(task["task_authority"]["task_class"]) if task else None
    continuation = (
        task is not None                                                   # 1, 2
        and max_age is not None and now - task["created_at"] <= max_age    # 3
        and req.task_class == task["task_authority"]["task_class"]         # 4
        and delegator == task["task_authority"]["delegator"]
        and set(requested) <= set(task["task_authority"]["scope"])
        and not is_scheduler(requester))                                   # 5

    if continuation:
        if _depth(act) > MAX_ACTORS:
            deny(f"actor chain longer than {MAX_ACTORS}",
                 txn=task["txn"], basis=task["task_basis"])
        # Section 5.2: same txn, value copied.
        return _mint(task["txn"], requester, requested, act, exp,
                     via="exchange", continuation=True)

    # Section 5.4: a new task. The presented token's value is not evidence for
    # it, and without a human interaction the value cannot be "human" (5.5).
    # Its authority still comes from the presented token: the same chain, the
    # same details, no more scope, no longer life.
    if _depth(act) > MAX_ACTORS:
        deny(f"actor chain longer than {MAX_ACTORS}")
    carried = subject.get("authorization_details") or []
    if any(x.get("type") != req.task_class for x in carried):
        deny("the presented token's details are for another task class")
    txn = _create_task(_determine_task_basis(requester, human_interaction=False),
                       requester, delegator, req.task_class, requested,
                       carried, parent=parent)
    return _mint(txn, requester, requested, act, exp,
                 via="exchange", continuation=False)
