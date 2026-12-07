"""Resource tests: the ERP reads task_basis as
draft-cadena-oauth-task-basis-00 section 6 says and uses it only to refuse."""
import json, os, sys, time
import jwt
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import erp.main as erp
from common.config import BROKER_SECRET, BROKER_ISSUER, ERP_AUDIENCE

@pytest.fixture
def e(tmp_path, monkeypatch):
    monkeypatch.setattr(erp, "AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    return TestClient(erp.app)

def _token(scope, **extra):
    now = int(time.time())
    claims = {"iss": BROKER_ISSUER, "aud": ERP_AUDIENCE,
              "sub": "maria@cadenacore.dev", "act": {"sub": "invoice-agent-01"},
              "client_id": "invoice-agent-01", "jti": "j1", "scope": scope,
              "iat": now, "exp": now + 60, **extra}
    return jwt.encode(claims, BROKER_SECRET, algorithm="HS256")

def _post(client, token):
    return client.post("/ledger", json={"account": "4000", "amount": 1.0},
                       headers={"Authorization": f"Bearer {token}"})

def test_ledger_posting_with_human_task_is_allowed(e):
    assert _post(e, _token("erp/ledger:post", txn="t1", task_basis="human")).status_code == 201

@pytest.mark.parametrize("extra", [
    {"txn": "t1", "task_basis": "agent"},
    {"txn": "t1", "task_basis": "schedule"},
    {"txn": "t1", "task_basis": "Human"},        # differs in case: unknown (3.1)
    {"txn": "t1", "task_basis": "operator"},     # a value this resource does not know
    {"task_basis": "human"},                     # no txn: treated as absent (6)
    {"txn": "t1"},                               # absent: never "human" (6)
])
def test_ledger_posting_without_a_human_task_is_refused(e, extra):
    assert _post(e, _token("erp/ledger:post", **extra)).status_code == 403

def test_value_never_adds_to_the_scope(e):
    # Section 6.1: "human" does not get past a missing scope.
    assert _post(e, _token("erp/invoices:read", txn="t1", task_basis="human")).status_code == 403

def test_reading_is_not_restricted_by_the_value(e):
    r = e.get("/invoices", headers={"Authorization":
                                    f"Bearer {_token('erp/invoices:read', txn='t1', task_basis='agent')}"})
    assert r.status_code == 200
    assert r.json()["served_to"]["task_basis"] == "agent"

def test_every_access_decision_is_recorded_with_value_and_txn(e):
    _post(e, _token("erp/ledger:post", txn="t1", task_basis="human"))
    _post(e, _token("erp/ledger:post", txn="t2", task_basis="agent"))
    _post(e, _token("erp/invoices:read", txn="t3", task_basis="human"))
    e.get("/invoices", headers={"Authorization": "Bearer not-a-token"})
    with open(erp.AUDIT_LOG) as f:
        lines = [json.loads(l) for l in f]
    assert [(l["event"], l["txn"], l["task_basis"]) for l in lines] == [
        ("resource_allowed", "t1", "human"),
        ("resource_denied", "t2", "agent"),
        ("resource_denied", "t3", "human"),
        ("resource_denied", None, None)]
    assert all(l["source"] == "erp" for l in lines)
