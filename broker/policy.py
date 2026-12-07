"""Policy decision: effective grant = task profile ∩ agent ceiling ∩ delegator rights.
Intersection, never union — this is what prevents privilege amplification."""
import hashlib, math, os, yaml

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

def _is_number(v) -> bool:
    # bool is an int in Python; NaN and infinity are not amounts. Only floats
    # go to isfinite, which overflows on very large ints.
    if isinstance(v, bool):
        return False
    return isinstance(v, int) or (isinstance(v, float) and math.isfinite(v))

def check_params(task_class: str, params: dict):
    """The catalog's rules for a task's params (paper section 5.2): only the
    params the class declares, of the declared type, the required ones
    present, within the class limits. Returns a reason to deny, or None."""
    profile = _load("task_catalog.yaml")["task_classes"].get(task_class) or {}
    declared = profile.get("params") or {}
    for name, value in params.items():
        kind = declared.get(name)
        if kind is None:
            return f"task class '{task_class}' does not take param '{name}'"
        if kind == "string" and not (isinstance(value, str) and value):
            return f"param '{name}' must be a non-empty string"
        if kind == "number" and not _is_number(value):
            return f"param '{name}' must be a finite number"
        if kind not in ("string", "number"):
            return f"catalog declares unknown type '{kind}' for param '{name}'"
    missing = [p for p in profile.get("required_params", []) if p not in params]
    if missing:
        return f"task class '{task_class}' needs params {missing}"
    amount_max = (profile.get("limits") or {}).get("amount_max")
    if amount_max is not None:
        amount = params.get("amount")
        if not _is_number(amount) or amount <= 0 or amount > amount_max:
            return f"amount outside the task class limit (0, {amount_max}]"
    return None

def requires_approval(task_class: str) -> bool:
    """Whether the catalog holds this task class for a person (False for an
    unknown class)."""
    profile = _load("task_catalog.yaml")["task_classes"].get(task_class) or {}
    return profile.get("approval_required") is True

def policy_version() -> str:
    """A short hash of the two policy files, recorded with every decision so
    the record can name the policy that produced it (paper section 8.2)."""
    h = hashlib.sha256()
    for name in ("task_catalog.yaml", "registry.yaml"):
        with open(os.path.join(BASE, name), "rb") as f:
            h.update(f.read())
    return h.hexdigest()[:12]
