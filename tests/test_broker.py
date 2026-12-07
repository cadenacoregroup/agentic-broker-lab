"""Broker tests for the task_basis and txn claims of
draft-cadena-oauth-task-basis-00. Section numbers are sections of that draft."""
import json, os, sys, time
import jwt
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import broker.main as broker
from common.config import BROKER_SECRET, BROKER_ISSUER, ERP_AUDIENCE
from idp.issue import user_token, agent_token, login

MARIA = "maria@cadenacore.dev"
INTERN = "intern@cadenacore.dev"
AGENT = "invoice-agent-01"
AGENT2 = "report-agent-02"
SCHEDULER = "nightly-scheduler"

@pytest.fixture
def b(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    broker.PENDING.clear()
    broker.TASKS.clear()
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

def _human_token(client, task_class="invoice_analysis", agent=AGENT):
    """Hold, the person signs in at the broker for this request, collect."""
    rid = _grant(client, {"task_class": task_class, "interact": True},
                 agent=agent).json()["grant_request_id"]
    r = client.post(f"/approve/{rid}", headers={"X-Approver": login(MARIA, rid)})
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
                                      "scope": ["erp/invoices:read"],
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
    rid = _grant(b, {"task_class": "ledger_posting"}).json()["grant_request_id"]
    assert broker.TASKS == {}                        # held: no task yet
    b.post(f"/approve/{rid}", headers={"X-Approver": login(MARIA, rid)})
    assert len(broker.TASKS) == 1

@pytest.mark.parametrize("make_token,status", [
    (lambda rid: user_token(MARIA), 401),                         # no sign-in for this request
    (lambda rid: login(MARIA, "other-request"), 401),             # sign-in for another request
    (lambda rid: login(MARIA, rid, auth_time=int(time.time()) - 3600), 401),  # before the request
    (lambda rid: login(INTERN, rid), 403),                        # not the delegating person
])
def test_only_a_fresh_sign_in_for_this_request_releases_it(b, make_token, status):
    rid = _grant(b, {"task_class": "ledger_posting"}).json()["grant_request_id"]
    r = b.post(f"/approve/{rid}", headers={"X-Approver": make_token(rid)})
    assert r.status_code == status
    assert broker.TASKS == {}

def test_approver_sees_the_request_and_never_receives_the_token(b):
    rid = _grant(b, {"task_class": "ledger_posting",
                     "params": {"account": "4000", "amount": 30000}}).json()["grant_request_id"]
    shown = b.get(f"/approve/{rid}").json()
    assert shown["params"] == {"account": "4000", "amount": 30000}
    r = b.post(f"/approve/{rid}", headers={"X-Approver": login(MARIA, rid)})
    assert "access_token" not in r.json()

def test_token_is_collected_once_by_the_requesting_agent(b):
    rid = _grant(b, {"task_class": "ledger_posting"}).json()["grant_request_id"]
    collect = lambda agent: b.post(f"/grant/{rid}/token",
                                   headers={"Authorization": f"Bearer {agent_token(agent)}"})
    assert collect(AGENT).status_code == 400        # authorization_pending
    b.post(f"/approve/{rid}", headers={"X-Approver": login(MARIA, rid)})
    assert collect(AGENT2).status_code == 403
    assert collect(AGENT).status_code == 200
    assert collect(AGENT).status_code == 404

def test_held_request_expires(b, monkeypatch):
    rid = _grant(b, {"task_class": "ledger_posting"}).json()["grant_request_id"]
    monkeypatch.setattr(broker, "HOLD_SECONDS", -1)
    r = b.post(f"/approve/{rid}", headers={"X-Approver": login(MARIA, rid)})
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
    # 4.5 and 5.3: a new task, and without an interaction it is not "human".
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
    _grant(b, {"task_class": "ledger_posting"}, INTERN)              # denied
    rid = _grant(b, {"task_class": "ledger_posting"}).json()["grant_request_id"]
    b.post(f"/approve/{rid}", headers={"X-Approver": login(MARIA, rid)})
    b.post(f"/grant/{rid}/token", headers={"Authorization": f"Bearer {agent_token(AGENT)}"})
    lines = _audit_lines()
    assert [e["event"] for e in lines] == ["granted", "denied", "denied",
                                           "pending_approval", "approved", "granted"]
    for e in lines:
        assert "task_basis" in e and "txn" in e
        assert "initiated_by" not in e
        if e["event"] == "denied":
            assert e["txn"] is None and e["task_basis"] == "agent"
        elif e["event"] == "pending_approval":
            assert e["txn"] is None and e["task_basis"] is None   # none determined yet
        else:
            assert e["txn"] in broker.TASKS
    assert lines[4]["task_basis"] == lines[5]["task_basis"] == "human"
    assert lines[4]["shown"]["task_class"] == "ledger_posting"
