"""Audit IAM role trust policies that trust the GitHub OIDC provider."""
import json
from dataclasses import dataclass

PROVIDER = "token.actions.githubusercontent.com"
HIGH, MEDIUM = "high", "medium"
SEV = {MEDIUM: 1, HIGH: 2}


class InputError(ValueError):
    pass


@dataclass
class Finding:
    role: str
    rule: str
    severity: str
    message: str
    fix: str


def _list(v):
    return [] if v is None else v if isinstance(v, list) else [v]


def _federated(stmt):
    p = stmt.get("Principal")
    if not isinstance(p, dict):
        return []
    return [str(x) for x in _list(p.get("Federated"))]


def _cond_values(cond, key):
    """Collect (operator, [values]) for a condition key, case-insensitive on the key."""
    out = []
    for op, body in (cond or {}).items():
        if not isinstance(body, dict):
            continue
        for k, v in body.items():
            if k.lower() == key:
                out.append((op, [str(x) for x in _list(v)]))
    return out


def check_role(name, trust):
    f = []
    for i, stmt in enumerate(_list(trust.get("Statement"))):
        if stmt.get("Effect") != "Allow":
            continue
        if not any(PROVIDER in p for p in _federated(stmt)):
            continue
        cond = stmt.get("Condition") or {}
        tag = f"statement {i}"
        acts = [a.lower() for a in _list(stmt.get("Action"))]
        if acts and "sts:assumerolewithwebidentity" not in acts and "sts:*" not in acts and "*" not in acts:
            continue
        sub = _cond_values(cond, f"{PROVIDER}:sub")
        aud = _cond_values(cond, f"{PROVIDER}:aud")
        if not sub:
            f.append(Finding(name, "no-sub-condition", HIGH,
                f"{tag}: trusts the GitHub OIDC provider with no :sub condition, so a workflow in ANY GitHub repository can assume this role.",
                "Add StringEquals/StringLike on token.actions.githubusercontent.com:sub, e.g. repo:ORG/REPO:ref:refs/heads/main."))
        for op, vals in sub:
            for v in vals:
                if v == "*":
                    f.append(Finding(name, "sub-wildcard", HIGH,
                        f"{tag}: :sub is '*', which matches every repository.",
                        "Pin the repo: repo:ORG/REPO:ref:refs/heads/main."))
                elif op.lower().startswith("stringlike") or op.lower().startswith("forallvalues:stringlike"):
                    parts = v.split(":")
                    if v.startswith("repo:*") or (len(parts) > 1 and parts[0] == "repo" and "*" in parts[1].split("/")[0]):
                        f.append(Finding(name, "owner-wildcard", HIGH,
                            f"{tag}: ':sub' pattern '{v}' wildcards the GitHub owner, so repositories of other owners match.",
                            "Name the owner and repo explicitly."))
                    elif v.startswith("repo:") and "/" in v and v.split(":")[1].endswith("*") and v.split(":")[1].count("/") == 1 and v.split(":")[1].split("/")[1] == "*":
                        f.append(Finding(name, "repo-wildcard", MEDIUM,
                            f"{tag}: ':sub' pattern '{v}' matches every repository of the owner, including future and forked-in ones.",
                            "List the specific repositories this role is for."))
                    elif v.endswith(":*") or v.endswith("*") and v.count(":") <= 1:
                        f.append(Finding(name, "ref-wildcard", MEDIUM,
                            f"{tag}: ':sub' pattern '{v}' allows any branch, tag, pull request or environment.",
                            "Restrict to ref:refs/heads/main or an environment: repo:ORG/REPO:environment:prod."))
                    elif ":pull_request" in v:
                        f.append(Finding(name, "pull-request-sub", MEDIUM,
                            f"{tag}: ':sub' '{v}' lets pull-request workflows assume the role.",
                            "Use a read-only role for pull requests; keep write roles on protected refs or environments."))
        if not aud:
            f.append(Finding(name, "no-aud-condition", MEDIUM,
                f"{tag}: no :aud condition.",
                "Add StringEquals token.actions.githubusercontent.com:aud = sts.amazonaws.com."))
    return f


def load_roles(text):
    """Accept a single trust policy, {RoleName: policy}, or `aws iam list-roles` / get-role output."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise InputError(f"invalid JSON: {e}")
    if not isinstance(doc, dict):
        raise InputError("expected a JSON object")
    if "Roles" in doc:
        return {r.get("RoleName", f"role{i}"): r.get("AssumeRolePolicyDocument", {}) for i, r in enumerate(doc["Roles"])}
    if "Role" in doc:
        r = doc["Role"]
        return {r.get("RoleName", "role"): r.get("AssumeRolePolicyDocument", {})}
    if "Statement" in doc:
        return {"(policy)": doc}
    if all(isinstance(v, dict) and "Statement" in v for v in doc.values()) and doc:
        return doc
    raise InputError("no trust policy found: expected Statement, Role, Roles or {name: policy}")


def check_text(text):
    out = []
    for name, trust in load_roles(text).items():
        out.extend(check_role(name, trust))
    return out


def worst(findings):
    return max((SEV[f.severity] for f in findings), default=0)
