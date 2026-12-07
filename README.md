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
pytest                     # policy and broker tests
```

## The three acts

1. **Happy path** — agent declares `invoice_analysis`, receives a 10-minute
   read-only grant, calls the ERP. The response names the agent *and* the
   human it acted for.
2. **Boundaries** — undeclared task class: denied at the broker. Legitimate
   token used outside its scope: denied at the resource. A delegator without
   the underlying right: denied by empty intersection.
3. **The irreversible verb** — `ledger_posting` parks as `pending_approval`;
   only the delegating human can release it; the grant that results is still
   scoped and short-lived.

## task_basis (called `initiated_by` in the paper)

Every token the broker mints carries two claims from the Internet-Draft
[draft-cadena-oauth-task-basis-00](https://datatracker.ietf.org/doc/draft-cadena-oauth-task-basis/00/):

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

The broker does not yet have a step in which a person interacts with it, or
a scheduler identity, so every task it creates is `agent` (section 4.2.3).

The token also follows the draft's examples (Appendix A) and RFC 8693: `sub`
is the person the agent acts for, `act` names the agent, and `client_id` and
`jti` are present. At `paper-v1.0` the agent was in `sub` and the person in
`act`.

## Roadmap

- **Phase 1** — a production identity provider: OIDC sign-in, JWKS
  validation, the agent as a registered client, and RFC 8693 token exchange
  in `_mint`.
- **Phase 2** — delegation-chain hop (sub-agent receives the intersection of
  its parent's grant), divergence detection + revocation of live grants.
- **Phase 3** — a governance plane: directory-native agent identities and
  governed entitlements with named sponsors as the "may ever" ceiling; publish
  alongside the "Anatomy of an Identity Broker" essay.

*Deliberately not production-grade: one scenario, one resource, shapes over
robustness. HS256 shared secrets stand in for JWKS; a dict stands in for a
pending-approval store.*

© Cadena Core Group — MIT license.
