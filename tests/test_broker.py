"""Broker and resource tests for the task_basis and txn claims of
draft-cadena-oauth-task-basis-00. Section numbers are sections of that draft."""
import json, os, sys
import jwt
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import broker.main as broker
import erp.main as erp
from common.config import BROKER_SECRET, BROKER_ISSUER, ERP_AUDIENCE
from idp.issue import user_token, agent_token

MARIA = "maria@cadenacore.dev"
AGENT = "invoice-agent-01"

@pytest.fixture
def b(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    broker.PENDING.clear()
    broker.TASKS.clear()
    return TestClient(broker.app)

def _grant(client, decl, delegator=MARIA):
    return client.post("/grant", json=decl,
                       headers={"Authorization": f"Bearer {agent_token(AGENT)}",
                                "X-Delegation": user_token(delegator)})

def _claims(token):
    return jwt.decode(token, BROKER_SECRET, algorithms=["HS256"],
                      audience=ERP_AUDIENCE, issuer=BROKER_ISSUER)

def _audit_lines():
    with open(broker.AUDIT_LOG) as f:
        return [json.loads(line) for line in f]

@pytest.mark.parametrize("field,value", [("task_basis", "human"),
                                         ("initiated_by", "human"),
                                         ("task_id", "t-1"),
                                         ("txn", "t-1")])
def test_declaration_cannot_carry_task_identity_or_basis(b, field, value):
    # Sections 3.3 and 4.4: the broker assigns the task identifier and never
    # takes the value from what a client says about its own task.
    r = _grant(b, {"task_class": "invoice_analysis", field: value})
    assert r.status_code == 422
    assert broker.TASKS == {}

def test_token_names_person_as_subject_and_agent_as_actor(b):
    c = _claims(_grant(b, {"task_class": "invoice_analysis"}).json()["access_token"])
    assert c["sub"] == MARIA
    assert c["act"] == {"sub": AGENT}
    assert c["client_id"] == AGENT
    assert c["jti"]

def test_broker_determines_agent_without_interaction_or_scheduler(b):
    # Section 4.2.3; never "human" by default (section 4.3).
    c = _claims(_grant(b, {"task_class": "invoice_analysis"}).json()["access_token"])
    assert c["task_basis"] == "agent"
    assert "initiated_by" not in c

def test_txn_is_assigned_by_the_broker_and_recorded(b):
    # Sections 3.3 and 4.1.
    c = _claims(_grant(b, {"task_class": "invoice_analysis"}).json()["access_token"])
    task = broker.TASKS[c["txn"]]
    assert task["txn"] == c["txn"]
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

def test_held_request_keeps_its_txn_and_value_when_released(b):
    r = _grant(b, {"task_class": "ledger_posting"})
    rid = r.json()["grant_request_id"]
    held = [e for e in _audit_lines() if e["event"] == "pending_approval"][0]
    r = b.post(f"/approve/{rid}", headers={"X-Approver": user_token(MARIA)})
    c = _claims(r.json()["access_token"])
    assert c["txn"] == held["txn"]
    assert c["task_basis"] == held["task_basis"] == "agent"

def test_every_audit_line_carries_task_basis_and_txn(b):
    # Section 8: the value, or that none was determined, and the task
    # identifier, on every decision, including denied and held requests.
    _grant(b, {"task_class": "invoice_analysis"})                  # granted
    _grant(b, {"task_class": "payroll_review"})                    # denied
    _grant(b, {"task_class": "ledger_posting"}, "intern@cadenacore.dev")  # denied
    rid = _grant(b, {"task_class": "ledger_posting"}).json()["grant_request_id"]
    b.post(f"/approve/{rid}", headers={"X-Approver": user_token(MARIA)})
    lines = _audit_lines()
    assert [e["event"] for e in lines] == ["granted", "denied", "denied",
                                           "pending_approval", "approved", "granted"]
    for e in lines:
        assert e["task_basis"] == "agent"
        assert "txn" in e
        assert "initiated_by" not in e
        if e["event"] == "denied":
            assert e["txn"] is None       # a denied request creates no task
        else:
            assert e["txn"] in broker.TASKS

def test_resource_reads_person_from_sub_and_agent_from_act(b):
    token = _grant(b, {"task_class": "invoice_analysis"}).json()["access_token"]
    r = TestClient(erp.app).get("/invoices",
                                headers={"Authorization": f"Bearer {token}"})
    served = r.json()["served_to"]
    assert served["on_behalf_of"] == MARIA
    assert served["agent"] == AGENT
    assert served["txn"] == _claims(token)["txn"]
