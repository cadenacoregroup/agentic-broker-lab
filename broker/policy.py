"""Policy decision: effective grant = task profile ∩ agent ceiling ∩ delegator rights.
Intersection, never union — this is what prevents privilege amplification."""
import os, yaml

BASE = os.path.join(os.path.dirname(__file__), "..", "policy")

def _load(name):
    with open(os.path.join(BASE, name)) as f:
        return yaml.safe_load(f)

def evaluate(agent_id: str, delegator: str, task_class: str) -> dict:
    catalog = _load("task_catalog.yaml")["task_classes"]
    registry = _load("registry.yaml")

    profile = catalog.get(task_class)
    if profile is None:
        return {"decision": "deny", "reason": f"unknown task class '{task_class}'"}

    agent = registry["agents"].get(agent_id)
    if agent is None:
        return {"decision": "deny", "reason": f"agent '{agent_id}' not registered"}
    if task_class not in agent["allowed_task_classes"]:
        return {"decision": "deny",
                "reason": f"task class '{task_class}' outside agent ceiling"}

    user = registry["users"].get(delegator)
    if user is None:
        return {"decision": "deny", "reason": f"delegator '{delegator}' unknown"}

    effective = (set(profile["grants"])
                 & set(agent["resource_ceiling"])
                 & set(user["rights"]))
    if not effective:
        return {"decision": "deny",
                "reason": "empty intersection of task, agent ceiling, delegator rights"}

    return {"decision": "allow",
            "scope": sorted(effective),
            "ttl": profile["ttl_seconds"],
            "approval_required": profile["approval_required"]}

def task_max_age(task_class: str):
    """Maximum task age in seconds for a task class, or None if not set.
    A task past it cannot be continued (draft-cadena-oauth-task-basis-00,
    section 4.5)."""
    profile = _load("task_catalog.yaml")["task_classes"].get(task_class) or {}
    return profile.get("max_task_age_seconds")

def is_scheduler(agent_id: str) -> bool:
    """Whether the registry designates this requester as a scheduler
    (draft-cadena-oauth-task-basis-00, section 4.2.2)."""
    agent = _load("registry.yaml")["agents"].get(agent_id) or {}
    return agent.get("scheduler") is True
