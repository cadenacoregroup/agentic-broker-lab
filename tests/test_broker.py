"""Broker tests for the task_basis and txn claims of
draft-cadena-oauth-task-basis-01. Section numbers are sections of that draft."""
import json, os, sys, time
import jwt
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import broker.main as broker
from common.config import BROKER_SECRET, BROKER_ISSUER, ERP_AUDIENCE
from idp.issue import user_token, agent_token, authenticate, mint
from common.config import IDP_SECRET, IDP_ISSUER, BROKER_CLIENT_ID
from broker.policy import policy_version

MARIA = "maria@cadenacore.dev"
INTERN = "intern@cadenacore.dev"
AGENT = "invoice-agent-01"
AGENT2 = "report-agent-02"
SCHEDULER = "nightly-scheduler"
POSTING = {"task_class": "ledger_posting",
           "params": {"account": "4000", "amount": 30000}}

@pytest.fixture
def b(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    broker.PENDING.clear()
    broker.TASKS.clear()
    broker.SIGN_INS.clear()
    return TestClient(broker.app)

def _grant(client, decl, delegator=MARIA, agent=AGENT):
    return client.post("/grant", json=decl,
                       headers={"Authorization": f"Bearer {agent_token(agent)}",
                                "X-Delegation": user_token(delegator)})

def _claims(token):
    return jwt.decode(token, BROKER_SECRET, algorithms=["HS256"],
                      audience=ERP_AUDIENCE, issuer=BROKER_ISSUER)

def _audit_lines():
    with open(broker.AUDIT_LOG) as f:
        return [json.loads(line) for line in f]

def _id_token(**over):
    """An ID token from the mock IdP, with any claim replaced (for tests)."""
    now = int(time.time())
    claims = {"iss": IDP_ISSUER, "aud": BROKER_CLIENT_ID, "sub": MARIA, "typ": "id",
              "nonce": "n", "auth_time": now, "iat": now, "exp": now + 120, **over}
    return jwt.encode(claims, IDP_SECRET, algorithm="HS256")

def _sign_in(client, rid, who=MARIA):
    """The person opens the request; the broker sends them to the IdP with
    its own state and nonce; the IdP's answer goes back to the broker."""
    req = client.get(f"/approve/{rid}").json()["sign_in"]
    id_token = authenticate(who, req["client_id"], req["state"], req["nonce"], req["prompt"])
    return client.post(f"/approve/{rid}/signed-in",
                       json={"state": req["state"], "id_token": id_token})

def _approve(client, rid, who=MARIA):
    """Sign in for the request, see it, approve it."""
    r = _sign_in(client, rid, who)
    if r.status_code != 200:
        return r
    return client.post(f"/approve/{rid}",
                       headers={"X-Approval-Session": r.json()["approval_session"]})

def _human_token(client, task_class="invoice_analysis", agent=AGENT):
    """Hold, the person signs in at the broker for this request, collect."""
    rid = _grant(client, {"task_class": task_class, "interact": True},
                 agent=agent).json()["grant_request_id"]
    r = _approve(client, rid)
    assert r.status_code == 200, r.text
    r = client.post(f"/grant/{rid}/token",
                    headers={"Authorization": f"Bearer {agent_token(agent)}"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]

def _exchange(client, subject_token, task_class="invoice_analysis",
              agent=AGENT2, scope=None):
    body = {"subject_token": subject_token, "task_class": task_class}
    if scope is not None:
        body["scope"] = scope
    return client.post("/exchange", json=body,
                       headers={"Authorization": f"Bearer {agent_token(agent)}"})

# ---- the request cannot carry the value or the task identifier ----

@pytest.mark.parametrize("field,value", [("task_basis", "human"),
                                         ("initiated_by", "human"),
                                         ("task_id", "t-1"),
                                         ("txn", "t-1")])
def test_declaration_cannot_carry_task_identity_or_basis(b, field, value):
    # Sections 3.3 and 4.4.
    r = _grant(b, {"task_class": "invoice_analysis", field: value})
    assert r.status_code == 422
    assert broker.TASKS == {}

# ---- token layout ----

def test_token_names_person_as_subject_and_agent_as_actor(b):
    c = _claims(_grant(b, {"task_class": "invoice_analysis"}).json()["access_token"])
    assert c["sub"] == MARIA
    assert c["act"] == {"sub": AGENT}
    assert c["client_id"] == AGENT
    assert c["jti"]

def test_txn_is_assigned_by_the_broker_and_recorded(b):
    # Sections 3.3 and 4.1.
    c = _claims(_grant(b, {"task_class": "invoice_analysis"}).json()["access_token"])
    task = broker.TASKS[c["txn"]]
    assert task["task_basis"] == c["task_basis"]
    assert task["task_authority"] == {"task_class": "invoice_analysis",
                                      "scope": ["erp/invoices:read"], "details": [],
                                      "delegator": MARIA, "agent": AGENT}
    assert isinstance(task["created_at"], int)

def test_each_task_gets_its_own_txn_and_each_token_its_own_jti(b):
    c1 = _claims(_grant(b, {"task_class": "invoice_analysis"}).json()["access_token"])
    c2 = _claims(_grant(b, {"task_class": "invoice_analysis"}).json()["access_token"])
    assert c1["txn"] != c2["txn"]
    assert c1["jti"] != c2["jti"]

# ---- "agent" (4.2.3) ----

def test_standing_delegation_without_interaction_is_agent(b):
    # A token that names the person is not a human interaction (4.2.1).
    c = _claims(_grant(b, {"task_class": "invoice_analysis"}).json()["access_token"])
    assert c["task_basis"] == "agent"
    assert "auth_time" not in c
    assert "initiated_by" not in c

# ---- "human" (4.2.1) ----

def test_sign_in_at_the_broker_for_the_request_gives_human(b):
    c = _claims(_human_token(b))
    assert c["task_basis"] == "human"
    assert isinstance(c["auth_time"], int)          # 4.2.1 SHOULD
    assert broker.TASKS[c["txn"]]["task_basis"] == "human"

def test_task_is_created_when_the_person_approves(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    assert broker.TASKS == {}                        # held: no task yet
    _approve(b, rid)
    assert len(broker.TASKS) == 1

# Section 4.2.1 of -01: the broker relies on the IdP to authenticate the
# person, so only an answer to the broker's own request, bound to it and
# showing a prompt for it, counts. Each case below is refused.
@pytest.mark.parametrize("result,status", [
    (lambda req: user_token(MARIA), 401),                                  # names Maria; no sign-in
    (lambda req: authenticate(MARIA, AGENT, req["state"], req["nonce"], "login"), 401),  # sign-in at the agent
    (lambda req: _id_token(nonce="someone-else's"), 401),                  # not the broker's nonce
    (lambda req: _id_token(nonce=req["nonce"], typ="user"), 401),          # not an ID token
    (lambda req: _id_token(nonce=req["nonce"],
                           auth_time=int(time.time()) - 3600), 401),       # before the broker asked
    (lambda req: _id_token(nonce=req["nonce"], sub=INTERN), 403),          # not the delegating person
])
def test_only_the_idp_answer_to_the_brokers_request_counts(b, result, status):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    req = b.get(f"/approve/{rid}").json()["sign_in"]
    r = b.post(f"/approve/{rid}/signed-in", json={"state": req["state"], "id_token": result(req)})
    assert r.status_code == status
    assert broker.TASKS == {} and broker.PENDING[rid]["session"] is None

def test_a_state_the_broker_did_not_issue_is_refused(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    req = b.get(f"/approve/{rid}").json()["sign_in"]
    token = authenticate(MARIA, BROKER_CLIENT_ID, "made-up", req["nonce"], "login")
    r = b.post(f"/approve/{rid}/signed-in", json={"state": "made-up", "id_token": token})
    assert r.status_code == 401

def test_a_state_is_used_once_and_only_for_its_request(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    other = _grant(b, POSTING).json()["grant_request_id"]
    req = b.get(f"/approve/{rid}").json()["sign_in"]
    token = authenticate(MARIA, BROKER_CLIENT_ID, req["state"], req["nonce"], "login")
    assert b.post(f"/approve/{other}/signed-in",
                  json={"state": req["state"], "id_token": token}).status_code == 401
    req = b.get(f"/approve/{rid}").json()["sign_in"]
    token = authenticate(MARIA, BROKER_CLIENT_ID, req["state"], req["nonce"], "login")
    body = {"state": req["state"], "id_token": token}
    assert b.post(f"/approve/{rid}/signed-in", json=body).status_code == 200
    assert b.post(f"/approve/{rid}/signed-in", json=body).status_code == 401

def test_a_sign_in_request_expires(b, monkeypatch):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    monkeypatch.setattr(broker, "SIGN_IN_SECONDS", -1)
    assert _sign_in(b, rid).status_code == 401

def test_no_human_without_an_arrangement_that_the_idp_prompts(b, monkeypatch):
    # Fourth condition: the result, or the arrangement with the IdP, shows a prompt.
    rid = _grant(b, POSTING).json()["grant_request_id"]
    monkeypatch.setattr(broker, "IDP_PROMPTS_WHEN_ASKED", False)
    assert _sign_in(b, rid).status_code == 401
    assert broker.TASKS == {}

def test_the_mock_idp_answers_only_requests_that_ask_it_to_prompt():
    with pytest.raises(ValueError):
        authenticate(MARIA, BROKER_CLIENT_ID, "s", "n", "none")

def test_approval_needs_the_session_from_the_sign_in(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    assert b.post(f"/approve/{rid}", headers={"X-Approval-Session": "guess"}).status_code == 401
    session = _sign_in(b, rid).json()["approval_session"]
    assert b.post(f"/approve/{rid}", headers={"X-Approval-Session": "guess"}).status_code == 401
    assert b.post(f"/approve/{rid}", headers={"X-Approval-Session": session}).status_code == 200
    assert b.post(f"/approve/{rid}", headers={"X-Approval-Session": session}).status_code == 401

def test_an_approval_session_expires(b, monkeypatch):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    session = _sign_in(b, rid).json()["approval_session"]
    broker.PENDING[rid]["session"]["expires"] = int(time.time()) - 1
    assert b.post(f"/approve/{rid}", headers={"X-Approval-Session": session}).status_code == 401
    assert broker.TASKS == {}

def test_approver_sees_the_request_only_after_signing_in(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    first = b.get(f"/approve/{rid}").json()
    assert set(first) == {"sign_in", "return_to"}
    r = _sign_in(b, rid)
    assert r.json()["request"]["params"] == {"account": "4000", "amount": 30000}
    r = b.post(f"/approve/{rid}", headers={"X-Approval-Session": r.json()["approval_session"]})
    assert "access_token" not in r.json()

def test_signed_approval_delivered_by_the_agent_is_not_human(b):
    # Section 4.2.1 and 4.2.3 of -01; Appendix B. Whatever the agent brings,
    # the task it creates is "agent".
    evidence = authenticate(MARIA, AGENT, "s", "n", "login")
    assert _grant(b, {"task_class": "invoice_analysis",
                      "params": {"approval": evidence}}).status_code == 403   # unknown param
    assert _grant(b, {"task_class": "invoice_analysis",
                      "approval": evidence}).status_code == 422               # unknown field
    r = b.post("/grant", json={"task_class": "invoice_analysis"},
               headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                        "X-Delegation": user_token(MARIA), "X-Approval": evidence})
    assert _claims(r.json()["access_token"])["task_basis"] == "agent"         # ignored

def test_collection_after_the_window_is_refused(b, monkeypatch):
    # Definition of "human interaction" in -01 section 2: what the requester
    # presents afterwards works once, within a short time.
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _approve(b, rid)
    monkeypatch.setattr(broker, "HOLD_SECONDS", -1)
    r = b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    assert r.status_code == 404

def test_token_is_collected_once_by_the_requesting_agent(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    collect = lambda agent: b.post(f"/grant/{rid}/token",
                                   headers={"Authorization": f"Bearer {agent_token(agent)}"})
    assert collect(AGENT).status_code == 400        # authorization_pending
    _approve(b, rid)
    assert collect(AGENT2).status_code == 403
    assert collect(AGENT).status_code == 200
    assert collect(AGENT).status_code == 404

def test_held_request_expires(b, monkeypatch):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    monkeypatch.setattr(broker, "HOLD_SECONDS", -1)
    r = _approve(b, rid)
    assert r.status_code == 404
    assert broker.TASKS == {}

# ---- "schedule" (4.2.2) ----

def test_designated_scheduler_gives_schedule(b):
    c = _claims(_grant(b, {"task_class": "invoice_analysis"},
                       agent=SCHEDULER).json()["access_token"])
    assert c["task_basis"] == "schedule"
    assert c["client_id"] == SCHEDULER
    assert c["sub"] == MARIA

# ---- continuation and new tasks (section 5) ----

def test_continuation_keeps_txn_and_value_and_nests_the_actor(b):
    subject = _human_token(b)
    s = _claims(subject)
    r = _exchange(b, subject)
    c = _claims(r.json()["access_token"])
    assert c["txn"] == s["txn"]                       # 5.2
    assert c["task_basis"] == "human"
    assert c["act"] == {"sub": AGENT2, "act": {"sub": AGENT}}
    assert c["client_id"] == AGENT2
    assert c["auth_time"] == s["auth_time"]
    assert c["exp"] <= s["exp"]                       # lifetime only narrows
    assert set(c["scope"].split()) <= set(s["scope"].split())

def test_continuation_of_an_agent_task_stays_agent(b):
    subject = _grant(b, {"task_class": "invoice_analysis"}).json()["access_token"]
    c = _claims(_exchange(b, subject).json()["access_token"])
    assert c["txn"] == _claims(subject)["txn"]
    assert c["task_basis"] == "agent"

def test_task_past_its_maximum_age_is_not_continued(b):
    # 4.5, 5.1 (condition 3) and 5.4: a new task, and without an interaction
    # it is not "human".
    subject = _human_token(b)
    s = _claims(subject)
    broker.TASKS[s["txn"]]["created_at"] -= 3600
    c = _claims(_exchange(b, subject).json()["access_token"])
    assert c["txn"] != s["txn"]
    assert c["task_basis"] == "agent"
    assert "auth_time" not in c

def test_scheduler_exchange_creates_a_new_task(b):
    # 5.1 condition 5.
    subject = _human_token(b)
    c = _claims(_exchange(b, subject, agent=SCHEDULER).json()["access_token"])
    assert c["txn"] != _claims(subject)["txn"]
    assert c["task_basis"] == "schedule"

def test_token_without_task_basis_is_not_continued(b):
    s = _claims(_human_token(b))
    forged = {k: v for k, v in s.items() if k != "task_basis"}
    token = jwt.encode(forged, BROKER_SECRET, algorithm="HS256")
    c = _claims(_exchange(b, token).json()["access_token"])
    assert c["txn"] != s["txn"]
    assert c["task_basis"] == "agent"

def test_exchange_never_yields_human_except_by_continuation(b):
    # Section 5.5, over every path this broker has.
    human = _human_token(b)
    agent = _grant(b, {"task_class": "invoice_analysis"}).json()["access_token"]
    sched = _grant(b, {"task_class": "invoice_analysis"}, agent=SCHEDULER).json()["access_token"]
    for subject in (human, agent, sched):
        for requester in (AGENT, AGENT2, SCHEDULER):
            r = _exchange(b, subject, agent=requester)
            if r.status_code != 200:
                continue
            c = _claims(r.json()["access_token"])
            if c["task_basis"] == "human":
                assert c["txn"] == _claims(human)["txn"]

def test_exchange_cannot_widen_scope_or_reach_an_approval_class(b):
    subject = _human_token(b)
    assert _exchange(b, subject, scope=["erp/ledger:post"]).status_code == 403
    assert _exchange(b, subject, task_class="ledger_posting",
                     agent=AGENT).status_code == 403

# ---- the value is recorded with every decision (section 8) ----

def test_every_audit_line_carries_task_basis_and_txn(b):
    _grant(b, {"task_class": "invoice_analysis"})                    # granted
    _grant(b, {"task_class": "payroll_review"})                      # denied
    _grant(b, POSTING, INTERN)              # denied
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _approve(b, rid)
    b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    lines = _audit_lines()
    assert [e["event"] for e in lines] == ["granted", "denied", "denied", "pending_approval",
                                           "sign_in_started", "signed_in", "approved", "granted"]
    for e in lines:
        assert "task_basis" in e and "txn" in e
        assert "initiated_by" not in e
        if e["event"] == "denied":
            assert e["txn"] is None
        elif e["event"] in ("pending_approval", "sign_in_started", "signed_in"):
            assert e["txn"] is None and e["task_basis"] is None   # none determined yet
        else:
            assert e["txn"] in broker.TASKS
    assert lines[1]["task_basis"] == "agent"     # payroll_review: would not be held
    assert lines[2]["task_basis"] is None        # ledger_posting: held class, none determined
    assert lines[6]["task_basis"] == lines[7]["task_basis"] == "human"
    assert lines[6]["shown"]["task_class"] == "ledger_posting"
    assert isinstance(lines[5]["auth_time"], int)

# ---- Part 4: model fixes (paper sections 5.2, 6.3, 7.2, 8.2) ----

def test_every_rejection_is_recorded(b):
    bad = {"Authorization": "Bearer not-a-token", "X-Delegation": user_token(MARIA)}
    b.post("/grant", json={"task_class": "invoice_analysis"}, headers=bad)       # 401
    _grant(b, {"task_class": "invoice_analysis", "task_basis": "human"})          # 422
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _sign_in(b, rid, INTERN)                                                      # 403
    _sign_in(b, "nope")                                     # 401: no sign-in kept for an unknown id
    b.get("/no-such-path")                                                        # 404
    rejected = [e for e in _audit_lines() if e["event"] == "rejected"]
    assert [(e["status"], e["path"]) for e in rejected] == [
        (401, "/grant"), (422, "/grant"), (403, f"/approve/{rid}/signed-in"),
        (401, "/approve/nope/signed-in"), (404, "/no-such-path")]
    assert all(e["txn"] is None and e["task_basis"] is None for e in rejected)

def test_policy_denials_are_recorded_once(b):
    _grant(b, {"task_class": "payroll_review"})
    assert [e["event"] for e in _audit_lines()] == ["denied"]

def test_every_line_names_the_policy_version(b):
    _grant(b, {"task_class": "invoice_analysis"})
    _grant(b, {"task_class": "payroll_review"})
    b.post("/grant", json={}, headers={})
    assert {e["policy_version"] for e in _audit_lines()} == {policy_version()}

def test_grant_does_not_outlive_the_delegation(b):
    short = mint(MARIA, "user", ttl=5)
    r = b.post("/grant", json={"task_class": "invoice_analysis"},
               headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                        "X-Delegation": short})
    c = _claims(r.json()["access_token"])
    assert c["exp"] <= jwt.decode(short, options={"verify_signature": False})["exp"]

def test_held_request_ends_with_its_delegation(b):
    short = mint(MARIA, "user", ttl=1)
    r = b.post("/grant", json=POSTING,
               headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                        "X-Delegation": short})
    rid = r.json()["grant_request_id"]
    time.sleep(2)
    r = _approve(b, rid)
    assert r.status_code == 404
    assert broker.TASKS == {}

def test_token_carries_what_was_approved(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _approve(b, rid)
    r = b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    c = _claims(r.json()["access_token"])
    assert c["authorization_details"] == [{"type": "ledger_posting",
                                           "account": "4000", "amount": 30000}]

def test_continuation_keeps_the_approved_details(b):
    rid = _grant(b, {"task_class": "invoice_analysis", "params": {"quarter": "Q2"},
                     "interact": True}).json()["grant_request_id"]
    _approve(b, rid)
    subject = b.post(f"/grant/{rid}/token",
                     headers={"Authorization": f"Bearer {agent_token(AGENT)}"}).json()["access_token"]
    c = _claims(_exchange(b, subject).json()["access_token"])
    assert c["authorization_details"] == [{"type": "invoice_analysis", "quarter": "Q2"}]

@pytest.mark.parametrize("params", [{}, {"account": "4000"},
                                    {"account": "4000", "amount": 60000},
                                    {"account": "4000", "amount": -5},
                                    {"account": "4000", "amount": "lots"}])
def test_posting_outside_the_catalog_limits_is_denied(b, params):
    r = _grant(b, {"task_class": "ledger_posting", "params": params})
    assert r.status_code == 403
    assert broker.PENDING == {}

def test_only_the_signed_in_person_can_see_a_held_request(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    assert "request" not in b.get(f"/approve/{rid}").json()
    assert _sign_in(b, rid, INTERN).status_code == 403
    assert _sign_in(b, rid).json()["request"]["task_class"] == "ledger_posting"

def test_signing_secrets_are_long_enough():
    from common.config import IDP_SECRET
    assert len(IDP_SECRET.encode()) >= 32 and len(BROKER_SECRET.encode()) >= 32

def test_actor_chain_has_a_maximum_length(b):
    t1 = _human_token(b)                                                  # 1 actor
    t2 = _exchange(b, t1, agent=AGENT2).json()["access_token"]            # 2
    t3 = _exchange(b, t2, agent=AGENT).json()["access_token"]             # 3
    assert _claims(t3)["txn"] == _claims(t1)["txn"]
    r = _exchange(b, t3, agent=AGENT2)                                    # 4
    assert r.status_code == 403
    assert "actor chain" in r.json()["detail"]

# ---- independent review, 2026-12-07: one test per finding ----

def _lines(event):
    return [e for e in _audit_lines() if e["event"] == event]

def test_new_task_by_exchange_cannot_restart_the_chain(b):
    # Finding 1: the scheduler path used to start a fresh one-actor chain.
    t1 = _human_token(b)
    t2 = _exchange(b, t1, agent=AGENT2).json()["access_token"]
    t3 = _exchange(b, t2, agent=AGENT).json()["access_token"]
    r = _exchange(b, t3, agent=SCHEDULER)
    assert r.status_code == 403 and "actor chain" in r.json()["detail"]

def test_new_task_by_exchange_keeps_the_chain_and_details(b):
    rid = _grant(b, {"task_class": "invoice_analysis", "params": {"quarter": "Q2"},
                     "interact": True}).json()["grant_request_id"]
    _approve(b, rid)
    subject = b.post(f"/grant/{rid}/token",
                     headers={"Authorization": f"Bearer {agent_token(AGENT)}"}).json()["access_token"]
    s = _claims(subject)
    c = _claims(_exchange(b, subject, agent=SCHEDULER).json()["access_token"])
    assert c["txn"] != s["txn"] and c["task_basis"] == "schedule"
    assert c["act"] == {"sub": SCHEDULER, "act": {"sub": AGENT}}
    assert c["authorization_details"] == s["authorization_details"]
    assert c["exp"] <= s["exp"]
    granted = _lines("granted")[-1]
    assert granted["parent"] == {"txn": s["txn"], "jti": s["jti"]}

def test_exchange_never_widens_scope_beyond_the_presented_token(b):
    # Finding 1: a ledger token used to yield an invoices token.
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _approve(b, rid)
    ledger = b.post(f"/grant/{rid}/token",
                    headers={"Authorization": f"Bearer {agent_token(AGENT)}"}).json()["access_token"]
    r = _exchange(b, ledger, agent=AGENT2)
    assert r.status_code == 403
    assert r.json()["detail"] == "requested scope outside the presented token"

@pytest.mark.parametrize("params,why", [
    ({"account": "4000", "amount": True}, "bool is not an amount"),
    ({"account": 4000, "amount": 10}, "account must be a string"),
    ({"account": "", "amount": 10}, "empty account"),
    ({"account": "4000", "amount": 10, "memo": "x"}, "param the class does not take"),
    ({"account": "4000", "amount": 10, "type": "x"}, "cannot replace the details type"),
])
def test_posting_params_are_checked_strictly(b, params, why):
    r = _grant(b, {"task_class": "ledger_posting", "params": params})
    assert r.status_code == 403, why
    assert broker.PENDING == {}

@pytest.mark.parametrize("amount", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_amount_is_denied_not_an_error(b, amount):
    body = '{"task_class": "ledger_posting", "params": {"account": "4000", "amount": %s}}' % amount
    r = b.post("/grant", content=body,
               headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                        "X-Delegation": user_token(MARIA),
                        "Content-Type": "application/json"})
    assert r.status_code == 403
    assert broker.PENDING == {}

def test_details_type_is_the_task_class():
    assert broker._details("invoice_analysis", {"quarter": "Q2", "type": "x"}) == \
        [{"quarter": "Q2", "type": "invoice_analysis"}]

def test_identity_token_without_expiry_is_refused_and_recorded(b):
    from common.config import IDP_SECRET, IDP_ISSUER
    no_exp = jwt.encode({"iss": IDP_ISSUER, "sub": MARIA, "typ": "user",
                         "iat": int(time.time())}, IDP_SECRET, algorithm="HS256")
    r = b.post("/grant", json={"task_class": "invoice_analysis"},
               headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                        "X-Delegation": no_exp})
    assert r.status_code == 401
    assert _lines("rejected")[-1]["status"] == 401

def test_internal_errors_are_recorded(b, monkeypatch):
    def boom(*a):
        raise RuntimeError("x")
    monkeypatch.setattr(broker, "evaluate", boom)
    r = TestClient(broker.app, raise_server_exceptions=False).post(
        "/grant", json={"task_class": "invoice_analysis"},
        headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                 "X-Delegation": user_token(MARIA)})
    assert r.status_code == 500
    assert _lines("rejected")[-1]["status"] == 500

def _deny_everything(monkeypatch):
    monkeypatch.setattr(broker, "evaluate",
                        lambda *a: {"decision": "deny", "reason": "policy changed"})

def test_held_request_is_decided_again_at_approval(b, monkeypatch):
    # Finding 4.
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _deny_everything(monkeypatch)
    assert _approve(b, rid).status_code == 403
    assert broker.TASKS == {} and broker.PENDING == {}
    assert _lines("denied")[-1]["grant_request_id"] == rid

def test_held_request_is_decided_again_at_collection(b, monkeypatch):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _approve(b, rid)
    _deny_everything(monkeypatch)
    r = b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    assert r.status_code == 403
    d = _lines("denied")[-1]
    assert d["txn"] in broker.TASKS and d["task_basis"] == "human"


def test_refusals_after_sign_in_record_who(b):
    # Finding 7.
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _sign_in(b, rid, INTERN)
    _approve(b, rid)
    b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT2)}"})
    rejected = _lines("rejected")
    assert rejected[0]["approver"] == INTERN and rejected[0]["grant_request_id"] == rid
    assert rejected[1]["agent"] == AGENT2 and rejected[1]["grant_request_id"] == rid

def test_polling_is_not_recorded_as_a_refusal(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    r = b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    assert r.status_code == 400
    assert _lines("rejected") == [] and len(_lines("collect_pending")) == 1

def test_chain_refusal_on_a_continuation_names_the_task(b):
    # Finding 6.
    t1 = _human_token(b)
    t2 = _exchange(b, t1, agent=AGENT2).json()["access_token"]
    t3 = _exchange(b, t2, agent=AGENT).json()["access_token"]
    _exchange(b, t3, agent=AGENT2)
    d = _lines("denied")[-1]
    assert d["txn"] == _claims(t1)["txn"] and d["task_basis"] == "human"

def test_exchange_denials_are_recorded_once(b):
    subject = _human_token(b)
    _exchange(b, subject, scope=["erp/ledger:post"])
    assert len(_lines("denied")) == 1 and _lines("rejected") == []

def test_every_kind_of_line_names_the_policy_version(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]                  # pending
    _sign_in(b, rid, INTERN)                                             # rejected after sign-in
    _approve(b, rid)                                                     # approved
    b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    events = {e["event"] for e in _audit_lines()}
    assert {"pending_approval", "rejected", "approved", "granted"} <= events
    assert {e["policy_version"] for e in _audit_lines()} == {policy_version()}

def test_collected_grant_does_not_outlive_the_delegation(b):
    short = mint(MARIA, "user", ttl=30)
    r = b.post("/grant", json=POSTING,
               headers={"Authorization": f"Bearer {agent_token(AGENT)}", "X-Delegation": short})
    rid = r.json()["grant_request_id"]
    _approve(b, rid)
    c = _claims(b.post(f"/grant/{rid}/token",
                       headers={"Authorization": f"Bearer {agent_token(AGENT)}"}).json()["access_token"])
    assert c["exp"] <= jwt.decode(short, options={"verify_signature": False})["exp"]

@pytest.mark.parametrize("requester", [AGENT2, SCHEDULER])   # continuation, new task
def test_exchanged_grant_does_not_outlive_the_presented_token(b, requester):
    short = mint(MARIA, "user", ttl=30)
    subject = b.post("/grant", json={"task_class": "invoice_analysis"},
                     headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                              "X-Delegation": short}).json()["access_token"]
    c = _claims(_exchange(b, subject, agent=requester).json()["access_token"])
    assert c["exp"] <= _claims(subject)["exp"]

def test_held_request_state_is_not_revealed_without_a_sign_in(b):
    # The same answers whether or not the request exists.
    rid = _grant(b, POSTING).json()["grant_request_id"]
    for r_id in (rid, "0" * 32):
        assert set(b.get(f"/approve/{r_id}").json()) == {"sign_in", "return_to"}
        assert b.post(f"/approve/{r_id}", headers={"X-Approval-Session": "junk"}).status_code == 401
        assert b.post(f"/approve/{r_id}/signed-in",
                      json={"state": "junk", "id_token": "junk"}).status_code == 401

def test_request_ids_are_full_length(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    assert len(rid) == 32

# ---- independent review, second pass ----

def test_bad_delegation_names_the_authenticated_agent(b):
    r = b.post("/grant", json={"task_class": "invoice_analysis"},
               headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                        "X-Delegation": "junk"})
    assert r.status_code == 401
    assert _lines("rejected")[-1]["agent"] == AGENT

def test_redecision_never_lengthens_the_grant(b, monkeypatch):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _approve(b, rid)
    real = broker.evaluate
    monkeypatch.setattr(broker, "evaluate", lambda *a: {**real(*a), "ttl": 99999})
    r = b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    assert r.json()["expires_in"] <= 300

def test_redecision_can_shorten_the_grant(b, monkeypatch):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    _approve(b, rid)
    real = broker.evaluate
    monkeypatch.setattr(broker, "evaluate", lambda *a: {**real(*a), "ttl": 30})
    r = b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    assert r.json()["expires_in"] <= 30

def test_huge_amount_is_denied_not_an_error(b):
    r = _grant(b, {"task_class": "ledger_posting",
                   "params": {"account": "4000", "amount": 10 ** 400}})
    assert r.status_code == 403
    assert _lines("denied")

@pytest.mark.parametrize("amount", ["NaN", "Infinity"])
def test_audit_lines_stay_valid_json(b, amount):
    body = '{"task_class": "ledger_posting", "params": {"account": "4000", "amount": %s}}' % amount
    b.post("/grant", content=body,
           headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                    "X-Delegation": user_token(MARIA), "Content-Type": "application/json"})
    with open(broker.AUDIT_LOG) as f:
        for line in f:
            json.loads(line, parse_constant=lambda c: pytest.fail(f"bare {c} in audit"))

def test_unknown_param_type_in_the_catalog_is_refused(monkeypatch):
    import broker.policy as policy
    real = policy._load
    def load(name):
        data = real(name)
        if name == "task_catalog.yaml":
            data["task_classes"]["invoice_analysis"]["params"] = {"quarter": "strng"}
        return data
    monkeypatch.setattr(policy, "_load", load)
    assert "unknown type" in policy.check_params("invoice_analysis", {"quarter": "Q2"})

def test_details_cannot_cross_task_classes_on_a_new_task(b, monkeypatch):
    rid = _grant(b, {"task_class": "invoice_analysis", "params": {"quarter": "Q2"},
                     "interact": True}).json()["grant_request_id"]
    _approve(b, rid)
    subject = b.post(f"/grant/{rid}/token",
                     headers={"Authorization": f"Bearer {agent_token(AGENT)}"}).json()["access_token"]
    # A second class that shares the grant, as a future catalog might have.
    real = broker.evaluate
    monkeypatch.setattr(broker, "evaluate",
                        lambda a, d, c: real(a, d, "invoice_analysis") if c == "invoice_summary" else real(a, d, c))
    r = _exchange(b, subject, task_class="invoice_summary")
    assert r.status_code == 403 and "another task class" in r.json()["detail"]

def test_an_already_expired_grant_is_refused_before_a_task_exists(b):
    with pytest.raises(broker.Denied):
        broker._expiry(int(time.time()) - 1, path="/grant", agent=AGENT)
    assert broker.TASKS == {}

# ---- independent review of Part 5 ----

def test_sign_in_is_bound_to_the_browser_that_started_it(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    req = b.get(f"/approve/{rid}").json()["sign_in"]                  # Maria's browser
    other = TestClient(broker.app)                                     # another user agent
    token = authenticate(MARIA, req["client_id"], req["state"], req["nonce"], "login")
    r = other.post(f"/approve/{rid}/signed-in", json={"state": req["state"], "id_token": token})
    assert r.status_code == 401
    assert broker.PENDING[rid]["session"] is None

def test_approval_is_bound_to_the_browser_that_signed_in(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    session = _sign_in(b, rid).json()["approval_session"]
    other = TestClient(broker.app)
    assert other.post(f"/approve/{rid}", headers={"X-Approval-Session": session}).status_code == 401
    assert broker.TASKS == {}

def test_authentication_time_in_the_future_is_refused(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    req = b.get(f"/approve/{rid}").json()["sign_in"]
    token = _id_token(nonce=req["nonce"], auth_time=int(time.time()) + 10 ** 6)
    r = b.post(f"/approve/{rid}/signed-in", json={"state": req["state"], "id_token": token})
    assert r.status_code == 401

def test_pending_sign_ins_are_bounded(b, monkeypatch):
    monkeypatch.setattr(broker, "MAX_SIGN_INS", 5)
    rids = [_grant(b, POSTING).json()["grant_request_id"] for _ in range(20)]
    for rid in rids:
        b.get(f"/approve/{rid}")
    assert len(broker.SIGN_INS) <= 5
    assert {v["rid"] for v in broker.SIGN_INS.values()} <= set(rids[15:])

def test_calls_for_other_ids_do_not_push_out_a_persons_sign_in(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    req = b.get(f"/approve/{rid}").json()["sign_in"]
    noise = TestClient(broker.app)
    for i in range(50):
        noise.get(f"/approve/x{i}")
    assert set(broker.SIGN_INS) == {req["state"]}
    token = authenticate(MARIA, req["client_id"], req["state"], req["nonce"], "login")
    r = b.post(f"/approve/{rid}/signed-in", json={"state": req["state"], "id_token": token})
    assert r.status_code == 200

def test_sign_ins_per_request_are_capped(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    for _ in range(10):
        b.get(f"/approve/{rid}")
    assert len(broker.SIGN_INS) == broker.MAX_SIGN_INS_PER_REQUEST

def test_the_broker_never_adopts_a_cookie_the_browser_offers(b):
    rid = _grant(b, POSTING).json()["grant_request_id"]
    chosen = TestClient(broker.app, cookies={"broker_ua": "chosen"})
    r = chosen.get(f"/approve/{rid}")
    assert r.cookies.get("broker_ua") not in (None, "chosen")
    assert all(v["ua"] != "chosen" for v in broker.SIGN_INS.values())

def test_phase0_limit_requester_can_play_the_person(b):
    # Known Phase 0 limit, stated in the README: the mock IdP is a library
    # any process can call, and the broker cannot tell who delivers its
    # answer, so the requesting agent can sign in as Maria and obtain
    # "human". With a production IdP that authenticates the person in their
    # own browser and answers a redirect URI registered for the broker
    # (Phase 1), this test must be changed to expect a refusal.
    rid = _grant(b, POSTING).json()["grant_request_id"]
    agent_as_browser = TestClient(broker.app)
    req = agent_as_browser.get(f"/approve/{rid}").json()["sign_in"]
    token = authenticate(MARIA, req["client_id"], req["state"], req["nonce"], "login")
    session = agent_as_browser.post(f"/approve/{rid}/signed-in",
                                    json={"state": req["state"], "id_token": token}).json()["approval_session"]
    assert agent_as_browser.post(f"/approve/{rid}",
                                 headers={"X-Approval-Session": session}).status_code == 200
    r = b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    assert _claims(r.json()["access_token"])["task_basis"] == "human"
