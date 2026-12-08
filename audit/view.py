"""Render the audit log as human-readable attribution chains."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from common.config import AUDIT_LOG

ICONS = {"granted": "[GRANT]  ", "denied": "[DENY]   ",
         "pending_approval": "[PENDING]", "approved": "[APPROVE]",
         "resource_allowed": "[ERP OK] ", "resource_denied": "[ERP NO] ",
         "rejected": "[REJECT] ", "collect_pending": "[POLL]   ",
         "sign_in_started": "[SIGN-IN]", "signed_in": "[SIGNED] "}

def actors(act):
    chain = []
    while act:
        chain.append(act["sub"])
        act = act.get("act")
    return "<-".join(chain)

if not os.path.exists(AUDIT_LOG):
    sys.exit("no audit log yet — run the demo first")
for line in open(AUDIT_LOG):
    e = json.loads(line)
    icon = ICONS.get(e["event"], e["event"])
    if e["event"] in ("denied", "resource_denied", "rejected"):
        detail = f"reason: {e['reason']}"
        if e.get("status"):
            detail = f"{e['status']} {detail}"
    elif e["event"] in ("approved", "signed_in"):
        detail = f"by {e['approver']}"
    elif e["event"] == "sign_in_started":
        detail = "sent to the IdP"
    elif e["event"] == "resource_allowed":
        detail = e["path"]
    elif e["event"] == "collect_pending":
        detail = "authorization_pending"
    else:
        detail = f"scope={' '.join(e.get('scope', []))} ttl={e.get('ttl','-')}s"
        if e.get("via") == "exchange":
            detail += " exchange:" + ("continuation" if e.get("continuation") else "new task")
    agent = actors(e["act"]) if e.get("act") else e.get("agent")
    chain = f"{e.get('delegator') or '?'} -> {agent}" if agent else ""
    if e["event"] in ("rejected", "collect_pending"):
        chain = " ".join(f"{k}={e[k]}" for k in ("approver", "agent") if e.get(k))
    basis = f" via:{e['task_basis']}" if e.get("task_basis") else " via:none"
    txn = f" txn:{e['txn'][:8]}" if e.get("txn") else " txn:-"
    what = (e.get("task_class") or e.get("path")
            or (f"request {e['grant_request_id'][:8]}" if e.get("grant_request_id") else ""))
    policy = f"  [policy {e['policy_version']}]" if e.get("policy_version") else ""
    print(f"{e['ts']}  {icon}  {what}{basis}{txn}  {chain}  {detail}{policy}")
