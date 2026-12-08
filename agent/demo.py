"""The demo agent: three acts. Phase 0 uses a scripted planner;
swap in a real LLM later — the authorization flow doesn't change.

The person's steps (signing in at the broker) are scripted here too. In
Phase 0 the demo process can produce Maria's sign-in because it imports the
mock IdP; Phase 1 moves sign-in to a production identity provider."""
import os, sys
import httpx, jwt

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from common.config import BROKER_URL, ERP_URL, BROKER_CLIENT_ID
from idp.issue import user_token, agent_token, authenticate

MARIA = user_token("maria@cadenacore.dev")      # standing delegation
AGENT = agent_token("invoice-agent-01")
AGENT2 = agent_token("report-agent-02")
SCHEDULER = agent_token("nightly-scheduler")

def declare(task_class, params=None, interact=False):
    # The agent names the work. It does not name the task (the broker assigns
    # txn) or say how the task came to exist (the broker determines task_basis).
    d = {"task_class": task_class, "params": params or {}}
    if interact:
        d["interact"] = True
    return d

def peek(token):
    # Display only: read the claims without verifying them.
    c = jwt.decode(token, options={"verify_signature": False})
    act, chain = c["act"], []
    while act:
        chain.append(act["sub"])
        act = act.get("act")
    return (f"sub={c['sub']} act={'<-'.join(chain)} "
            f"txn={c['txn'][:8]} task_basis={c['task_basis']}")

def grant(decl, delegation=MARIA, requester=AGENT):
    return httpx.post(f"{BROKER_URL}/grant", json=decl,
                      headers={"Authorization": f"Bearer {requester}",
                               "X-Delegation": delegation})

def maria_signs_in_and_approves(rid):
    # Maria opens the request at the broker in her browser; the broker sends
    # her to the IdP to sign in for it. The IdP's answer comes back to the
    # broker in the same browser, with the broker's own state; only then
    # does the broker show her the request.
    browser = httpx.Client(base_url=BROKER_URL)
    req = browser.get(f"/approve/{rid}").json()["sign_in"]
    id_token = authenticate("maria@cadenacore.dev", req["client_id"],
                            req["state"], req["nonce"], req["prompt"])
    r = browser.post(f"/approve/{rid}/signed-in",
                     json={"state": req["state"], "id_token": id_token}).json()
    shown = r["request"]
    print(f"[maria]  signs in at the IdP, sees: {shown['task_class']} {shown['params']} "
          f"scope={shown['scope']} by {shown['agent']}")
    r = browser.post(f"/approve/{rid}",
                     headers={"X-Approval-Session": r["approval_session"]})
    print(f"[maria]  approves -> {r.status_code}")

def collect(rid, requester=AGENT):
    return httpx.post(f"{BROKER_URL}/grant/{rid}/token",
                      headers={"Authorization": f"Bearer {requester}"})

def act(n, title):
    print(f"\n{'='*62}\nACT {n} — {title}\n{'='*62}")

# ---------------- ACT 1: the happy path, and how each task came to exist ----------------
act(1, "Declared task, scoped grant, legitimate access")
r = grant(declare("invoice_analysis"))
print(f"[broker] grant: {r.status_code} scope={r.json().get('scope')} "
      f"ttl={r.json().get('expires_in')}s")
token = r.json()["access_token"]
print(f"[token]  {peek(token)}   (standing delegation, nobody signed in)")
r = httpx.get(f"{ERP_URL}/invoices", params={"quarter": "Q2"},
              headers={"Authorization": f"Bearer {token}"})
body = r.json()
print(f"[erp]    {r.status_code} — {len(body['invoices'])} invoices; "
      f"served to agent={body['served_to']['agent']} "
      f"on_behalf_of={body['served_to']['on_behalf_of']}")

# The agent cannot say how its task came to exist (section 4.4 of
# draft-cadena-oauth-task-basis-01).
r = grant({**declare("invoice_analysis"), "task_basis": "human"})
print(f"[broker] agent claims task_basis=human -> {r.status_code} "
      f"(the broker determines the value)")

# The same work with Maria present: the broker holds the request until she
# signs in at the broker for it.
rid = grant(declare("invoice_analysis", {"quarter": "Q2"}, interact=True)).json()["grant_request_id"]
maria_signs_in_and_approves(rid)
human = collect(rid).json()["access_token"]
print(f"[token]  {peek(human)}")

# The same work started by the nightly scheduler.
r = grant(declare("invoice_analysis"), requester=SCHEDULER)
print(f"[token]  {peek(r.json()['access_token'])}   (designated scheduler)")

# A second agent continues Maria's task through token exchange.
r = httpx.post(f"{BROKER_URL}/exchange",
               json={"subject_token": human, "task_class": "invoice_analysis"},
               headers={"Authorization": f"Bearer {AGENT2}"})
print(f"[token]  {peek(r.json()['access_token'])}   (continuation: same txn and value)")

# ---------------- ACT 2: the boundaries ----------------
act(2, "Out-of-scope attempts are denied — at broker AND at resource")
r = grant(declare("payroll_review"))
print(f"[broker] undeclared task class      -> {r.status_code}: {r.json()['detail']}")
r = httpx.get(f"{ERP_URL}/payroll", headers={"Authorization": f"Bearer {token}"})
print(f"[erp]    invoices token on /payroll -> {r.status_code}: {r.json()['detail']}")
r = httpx.post(f"{ERP_URL}/ledger", json={"account": "4000", "amount": 99.0},
               headers={"Authorization": f"Bearer {token}"})
print(f"[erp]    invoices token on /ledger  -> {r.status_code}: {r.json()['detail']}")
POSTING = {"account": "4000", "amount": 30000.0}
r = grant(declare("ledger_posting", POSTING), delegation=user_token("intern@cadenacore.dev"))
print(f"[broker] intern delegates posting   -> {r.status_code}: {r.json()['detail']}"
      f"  (empty intersection: delegator lacks the right)")
r = grant(declare("ledger_posting", {"account": "4000", "amount": 90000.0}))
print(f"[broker] posting above the catalog limit -> {r.status_code}: {r.json()['detail']}")
# Only the IdP's answer to the broker's own request counts
# (draft-cadena-oauth-task-basis-01, section 4.2.1). Other evidence the
# agent brings is refused. (In Phase 0 the agent could still play Maria at
# the mock IdP; the README says so.)
rid = grant(declare("ledger_posting", POSTING)).json()["grant_request_id"]
agent_browser = httpx.Client(base_url=BROKER_URL)
req = agent_browser.get(f"/approve/{rid}").json()["sign_in"]
r = agent_browser.post(f"/approve/{rid}/signed-in",
                       json={"state": req["state"], "id_token": MARIA})
print(f"[broker] agent sends a token that only names Maria -> {r.status_code}: "
      f"{r.json()['detail']}")
req = agent_browser.get(f"/approve/{rid}").json()["sign_in"]
elsewhere = authenticate("maria@cadenacore.dev", "invoice-agent-01",
                         req["state"], req["nonce"], "login")
r = agent_browser.post(f"/approve/{rid}/signed-in",
                       json={"state": req["state"], "id_token": elsewhere})
print(f"[broker] agent forwards Maria's sign-in at the agent -> {r.status_code}: "
      f"{r.json()['detail']}")

# ---------------- ACT 3: the irreversible verb ----------------
act(3, "Irreversible verb parks for the delegating human")
r = grant(declare("ledger_posting", POSTING))
rid = r.json()["grant_request_id"]
print(f"[broker] ledger_posting -> {r.json()['status']} (id={rid}, "
      f"approver={r.json()['approver']})")
print(f"[agent]  collect before approval -> {collect(rid).status_code} "
      f"(authorization_pending)")
maria_signs_in_and_approves(rid)
r = collect(rid)
print(f"[agent]  collects -> {r.status_code}, scope={r.json()['scope']} "
      f"ttl={r.json()['expires_in']}s")
token = r.json()["access_token"]
print(f"[token]  {peek(token)}")
r = httpx.post(f"{ERP_URL}/ledger", json={"account": "4000", "amount": 30000.0},
               headers={"Authorization": f"Bearer {token}"})
print(f"[erp]    {r.status_code} — posted {r.json()['posted']['amount']} "
      f"by agent={r.json()['by']['agent']} "
      f"on_behalf_of={r.json()['by']['on_behalf_of']} "
      f"task_basis={r.json()['by']['task_basis']}")
r = httpx.post(f"{ERP_URL}/ledger", json={"account": "4000", "amount": 30000.0},
               headers={"Authorization": f"Bearer {token}"})
print(f"[erp]    the same token again -> {r.status_code}: {r.json()['detail']}")
r = httpx.post(f"{ERP_URL}/ledger", json={"account": "4000", "amount": 30001.0},
               headers={"Authorization": f"Bearer {token}"})
print(f"[erp]    a different amount   -> {r.status_code}: {r.json()['detail']}")

print("\nDone. Run `python audit/view.py` to see the full attribution chain.\n")
