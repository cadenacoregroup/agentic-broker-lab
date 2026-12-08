"""Resource tests: the ERP reads task_basis as
draft-cadena-oauth-task-basis-01 section 6 says and uses it only to refuse."""
import json, os, sys, time, uuid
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
              "client_id": "invoice-agent-01", "jti": uuid.uuid4().hex,
              "scope": scope, "iat": now, "exp": now + 60, **extra}
    return jwt.encode(claims, BROKER_SECRET, algorithm="HS256")

def _post(client, token):
    return client.post("/ledger", json={"account": "4000", "amount": 1.0},
                       headers={"Authorization": f"Bearer {token}"})

APPROVED = [{"type": "ledger_posting", "account": "4000", "amount": 1.0}]

def test_ledger_posting_with_human_task_is_allowed(e):
    assert _post(e, _token("erp/ledger:post", txn="t1", task_basis="human",
                           authorization_details=APPROVED)).status_code == 201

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
    _post(e, _token("erp/ledger:post", txn="t1", task_basis="human",
                    authorization_details=APPROVED, jti="j-every"))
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

def _human_posting(**over):
    return _token("erp/ledger:post", txn="t1", task_basis="human",
                  authorization_details=over.pop("details", APPROVED), **over)

def test_posting_must_match_the_approval(e):
    other = [{"type": "ledger_posting", "account": "4000", "amount": 2.0}]
    assert _post(e, _human_posting(details=other)).status_code == 403
    assert _post(e, _human_posting(details=[])).status_code == 403

def test_approval_is_spent_by_one_posting(e):
    token = _human_posting()
    assert _post(e, token).status_code == 201
    assert _post(e, token).status_code == 403

def test_reading_is_held_to_the_declared_quarter(e):
    token = _token("erp/invoices:read", txn="t1", task_basis="agent",
                   authorization_details=[{"type": "invoice_analysis", "quarter": "Q2"}])
    get = lambda q: e.get("/invoices", params={"quarter": q},
                          headers={"Authorization": f"Bearer {token}"})
    assert get("Q2").status_code == 200
    assert get("Q3").status_code == 403

def test_malformed_requests_and_unknown_paths_are_recorded(e):
    e.post("/ledger", json={"account": "4000"},
           headers={"Authorization": f"Bearer {_human_posting()}"})        # 422
    e.get("/no-such-path")                                                  # 404
    with open(erp.AUDIT_LOG) as f:
        lines = [json.loads(l) for l in f]
    assert [(l["event"], l["path"], l["status"]) for l in lines] == [
        ("resource_denied", "/ledger", 422), ("resource_denied", "/no-such-path", 404)]

# ---- independent review, 2026-12-07 ----

def _post_raw(client, token, body):
    return client.post("/ledger", content=body,
                       headers={"Authorization": f"Bearer {token}",
                                "Content-Type": "application/json"})

@pytest.mark.parametrize("body", ['{"account": "4000", "amount": true}',
                                  '{"account": "4000", "amount": "1"}',
                                  '{"account": "4000", "amount": NaN}',
                                  '{"account": 4000, "amount": 1.0}',
                                  '{"account": "4000", "amount": 1.0, "memo": "x"}'])
def test_posting_body_is_strict(e, body):
    assert _post_raw(e, _human_posting(), body).status_code == 422

def test_body_errors_are_recorded_with_the_task(e):
    _post_raw(e, _human_posting(), '{"account": "4000", "amount": true}')
    with open(erp.AUDIT_LOG) as f:
        line = [json.loads(l) for l in f][-1]
    assert line["status"] == 422 and line["txn"] == "t1" and line["task_basis"] == "human"

def test_posting_to_another_account_is_refused(e):
    r = e.post("/ledger", json={"account": "4001", "amount": 1.0},
               headers={"Authorization": f"Bearer {_human_posting()}"})
    assert r.status_code == 403

def test_approved_amount_must_be_a_real_number(e):
    token = _human_posting(details=[{"type": "ledger_posting", "account": "4000", "amount": True}])
    assert _post(e, token).status_code == 403

def test_token_without_expiry_is_refused(e):
    claims = {"iss": BROKER_ISSUER, "aud": ERP_AUDIENCE, "sub": "m", "act": {"sub": "a"},
              "jti": "j", "scope": "erp/invoices:read", "txn": "t", "task_basis": "human"}
    token = jwt.encode(claims, BROKER_SECRET, algorithm="HS256")
    assert e.get("/invoices", headers={"Authorization": f"Bearer {token}"}).status_code == 401

# ---- -01 section 6: trust in the issuer for this claim ----

def test_value_from_an_issuer_not_trusted_for_the_claim_counts_as_absent(e, monkeypatch):
    # The ERP still accepts the broker's tokens; it just no longer relies on
    # their task_basis, so the posting is refused and the read shows no value.
    monkeypatch.setattr(erp, "TASK_BASIS_TRUSTED_ISSUERS", set())
    assert _post(e, _human_posting()).status_code == 403
    r = e.get("/invoices", headers={"Authorization":
                                    f"Bearer {_token('erp/invoices:read', txn='t1', task_basis='human')}"})
    assert r.status_code == 200 and r.json()["served_to"]["task_basis"] is None

def test_the_broker_is_trusted_for_the_claim():
    from common.config import TASK_BASIS_TRUSTED_ISSUERS
    assert TASK_BASIS_TRUSTED_ISSUERS == {BROKER_ISSUER}
