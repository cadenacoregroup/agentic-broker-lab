# Agentic Broker Lab

A minimal, working prototype of **runtime authorization for AI agents**: the
layer between agent runtimes and enterprise resources that turns a declared
task into a short-lived, narrowly-scoped, fully-attributed credential.

Companion code for the paper **"Runtime Authorization for AI Agents"**
(Cadena Core Group, July 2026; DOI
[10.5281/zenodo.21585832](https://doi.org/10.5281/zenodo.21585832)) and the
essay series starting with
*"Your Agents Don't Have an Authentication Problem. They Have an Authorization Problem."*
Paper and essays: [cadenacoregroup.com/research](https://cadenacoregroup.com/research/).

## The idea in one sentence

**Effective grant = task profile ∩ agent ceiling ∩ delegator rights** —
intersection at every hop, expiry instead of deprovisioning, attribution in
every log line.

## Architecture (Phase 0)

```
  agent (declares task)
     │  agent identity token + delegation token
     ▼
  BROKER  ──── policy: task_catalog.yaml ∩ registry.yaml
     │           │
     │           └── irreversible verb? → park for human approval
     │  mints short-lived scoped JWT (act claim = delegation chain)
     ▼
  MOCK ERP  (accepts broker tokens ONLY — never raw IdP tokens)

  every decision → audit/audit.jsonl
```

Phase 0 mocks the IdP (`idp/issue.py`). Phase 1 swaps it for a production
identity provider (OIDC sign-in, JWKS validation, RFC 8693 token exchange) —
nothing downstream changes.

## Quickstart

Requires Python 3.10+.

```bash
pip install -r requirements.txt
uvicorn broker.main:app --port 8001 &
uvicorn erp.main:app --port 8002 &
python agent/demo.py       # runs all three acts
python audit/view.py       # the attribution chain
pytest                     # policy, broker and resource tests
```

## The three acts

1. **Happy path** — agent declares `invoice_analysis`, receives a 10-minute
   read-only grant, calls the ERP. The response names the agent *and* the
   human it acted for. The same work is then run three more ways: with Maria
   signing in for the request, sent by the broker to the IdP (`human`), by
   the nightly scheduler (`schedule`),
   and continued by a second agent through token exchange (same `txn`).
2. **Boundaries** — undeclared task class: denied at the broker. Legitimate
   token used outside its scope: denied at the resource. A delegator without
   the underlying right: denied by empty intersection. Only the IdP's answer
   to the broker's own sign-in request can release a held request; a token
   that only names Maria, and Maria's sign-in at the agent, are refused.
3. **The irreversible verb** — `ledger_posting` parks as `pending_approval`;
   only the delegating human, signing in for that request through the
   broker, can release it; the agent collects a grant that is still scoped and
   short-lived. The ERP accepts the posting because it matches the account
   and amount Maria approved, the token has not been used, and the task is
   `human`. The value alone is not an approval of the posting.

## task_basis (called `initiated_by` in the paper)

Every token the broker mints carries two claims from the Internet-Draft
[draft-cadena-oauth-task-basis-01](https://datatracker.ietf.org/doc/draft-cadena-oauth-task-basis/01/):

- `txn` identifies the task. The broker assigns it and keeps a record of the
  task: identifier, value, task authority and creation time (draft sections
  3.3 and 4.1).
- `task_basis` states the basis on which the broker created the task:
  `human`, `schedule` or `agent` (section 3.1).

Both are also written on every audit line. A denied request creates no task,
so its line has `"txn": null`; the value the broker determined is still there
(section 8).

The paper (section 7.5) called this claim `initiated_by`. At the commit the
paper describes, tagged `paper-v1.0`, the agent declared the value and
`human` was the default. The draft changed the name and who sets the value:

- The broker determines the value from what it observed. It never takes it
  from what the agent says about its own task, and there is no default
  (sections 4.2 to 4.4). A task declaration that carries `task_basis`,
  `initiated_by` or a task identifier is refused.
- The name changed because an issuer can observe a person's part in creating
  a task, but not who decided the work should happen (section 3.2).

How the broker determines the value (section 4.2):

- `human`: the broker conducted a step with the person when it created the
  task. The agent asks the broker to hold the request (`interact`, or any
  task class that needs approval). The person opens `/approve/{id}`; the
  broker sends them to the IdP with a state and a nonce of its own and asks
  it to prompt, and binds the sign-in to that browser with a cookie. The
  IdP's answer comes back to `/approve/{id}/signed-in` in the same browser;
  only then does the broker show the request, and the person approves it.
  The agent then collects the token, once, within the hold window. The task
  is created when the person approves, so the approval is part of creating
  it (section 3.2).
- The broker relies on the IdP to authenticate the person. Section 4.2.1
  counts the result only under four conditions: the IdP is not the
  requester; the broker sent the person there for this request; the answer
  comes back to the broker, bound to its request, not as something the
  requester supplies; and it shows a prompt for this request. The broker
  checks what it can see: its state, used once and in the same browser; its
  nonce; an ID token addressed to the broker; and a prompt for this request
  (an authentication time not earlier than the broker's request and not in
  the future, and an arrangement that the IdP always prompts when asked,
  `IDP_PROMPTS_WHEN_ASKED`). A token that only
  names the person, a sign-in the person made at the agent or for another
  request, and a signed approval that anyone delivers are not a human
  interaction (section 4.2.1, Appendix B).
- `schedule`: the requester is a scheduler the registry designates
  (`nightly-scheduler`, section 4.2.2).
- `agent`: any other authenticated requester, including an agent acting on
  a standing delegation (section 4.2.3).

**Phase 0 limit.** The broker cannot tell who delivers the IdP's answer.
The mock IdP is a library that any process can call, and the sign-in
endpoints answer any caller, so a requesting agent can start the sign-in,
sign in as Maria at the mock IdP and obtain `human` with no person involved
(`test_phase0_limit_requester_can_play_the_person` shows it). The demo
script plays Maria the same way. So in Phase 0 the first and third
conditions are met only by how the flow is meant to be used, not enforced,
and the prompt rests on the configured arrangement. They hold when the
broker sends the person's own browser to a production IdP with an
authorization request it builds (forcing a prompt), and receives the answer
at a redirect URI registered for the broker, in that browser (Phase 1).
Even then, software that drives the person's browser can obtain `human`
(section 9.2), and an IdP that answers by cross-site POST needs the cookie
set with `SameSite=None` and `Secure`.

`/exchange` lets another agent continue a task (section 5). It is a
continuation only if the presented token carries the task's `txn`, the task
is within its maximum age (`max_task_age_seconds` in the catalog, section
4.5), the request stays within the task's authority, and the requester is
not a scheduler. A continuation keeps `txn` and the value and nests the new
agent in `act`; scope and lifetime only narrow. Anything else is a new task
with a value of its own, which cannot be `human` (sections 5.4, 5.5). A new
task started this way still takes its authority from the presented token:
the actor chain continues, the approved details carry over, and scope and
lifetime cannot exceed the presented token's. The record names the task and
token it came from.

The ERP reads `task_basis` only from an issuer it trusts to assert this
claim (`TASK_BASIS_TRUSTED_ISSUERS`, a decision separate from accepting the
issuer's tokens) and only from a token that also has `txn`. It treats an
absent or unknown value, or one from another issuer, as not `human`, and
uses it for one rule that only refuses: a ledger posting needs a `human`
task (sections 6, 6.1). "human" says a person took part in creating the
task, not that they approved this posting (section 3.2); the approval the
ERP checks is the approved details (section 6.2, first example). It records
every access decision with the value and `txn` (section 8). The value is
never an input to the grant computation in `broker/policy.py`.

The token follows RFC 8693 and section 5.2 of the draft: `sub` is the person
the agent acts for, `act` names the acting agent and nests earlier agents,
and `client_id` and `jti` are present. The draft's examples (Appendix A) show
`act` only once a second agent acts; this lab sets it from the first agent
on, as the paper's delegation chain does. At `paper-v1.0` the agent was in
`sub` and the person in `act`.

One difference from the draft's examples is deliberate. In Appendix A.4 an
agent starts a new task with authority the presented token did not have,
because the deployment separately allows it. This lab refuses that at
`/exchange`: authority only narrows along a chain (paper section 6.3). New
authority is requested at `/grant`, with a delegation. Nothing in the draft
requires an issuer to grant a request.

## What the broker enforces and records

These follow the paper's model (sections 5.2, 6.3, 7.2 and 8.2):

- **Approval covers one action.** The person signs in, opens the request,
  and approves what was shown; the record keeps what was shown. The task's
  params travel in every token of the task as `authorization_details`
  (RFC 9396). The ERP refuses a posting that differs from the approved
  account and amount, and refuses a second posting with the same token.
- **A held request is decided again** when the person approves it and when
  the agent collects it, under the policy then in force; it can only stay
  the same or narrow.
- **The catalog sets what a task may declare.** Each class lists the params
  it takes and their types; `ledger_posting` needs `account` and `amount`,
  and the amount must be a finite number within the class limit. Anything
  else is denied before anyone is asked.
- **A grant cannot outlive its delegation.** Its expiry is capped at the
  expiry of the delegation token behind it (or of the token presented at
  `/exchange`), and a held request ends when its delegation does.
- **Actor chains have a maximum length** (`MAX_ACTORS`, 3).
- **Every request the broker or the ERP refuses is recorded**, including
  invalid tokens, malformed requests, unknown paths and internal errors, not
  only policy denials. A refusal after the agent or the person has been
  authenticated names them; internal errors are recorded without a caller.
  Every broker line names the policy version: a hash of the two policy
  files.

## Roadmap

- **Phase 1** — a production identity provider: OIDC sign-in, JWKS
  validation, the agent as a registered client, and asymmetric signing of
  broker tokens. The simplified `/exchange` becomes a standard RFC 8693
  token endpoint.
- **Phase 2** — divergence detection and revocation of live grants. The
  delegation-chain hop already exists in simplified form (`/exchange`).
- **Phase 3** — a governance plane: directory-native agent identities and
  governed entitlements with named sponsors as the "may ever" ceiling; publish
  alongside the "Anatomy of an Identity Broker" essay.

*Deliberately not production-grade: one scenario, one resource, shapes over
robustness. HS256 shared secrets stand in for JWKS, and every process can
read them; dicts stand in for the task, pending-approval and spent-token
stores.*

© Cadena Core Group — MIT license.
