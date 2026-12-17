#!/usr/bin/env python3
"""
Local stand-in for Quince, for running WMS with Quince auth on a laptop.
Test data only, never deploy. Python 3.9+, standard library only.

    python3 mock-authorization-service.py          # http://localhost:8095  (PORT=... to change)
    export AUTHORIZATION_SERVICE_BASE_URL=http://localhost:8095   # roles and permissions (auth-manager)
    export QUINCE_USER_ACCESS_BASE_URL=http://localhost:8095      # user lists (WMS UserAccessClient)

What it serves:
  * The four GET endpoints auth-manager 2.6.3 calls (rbac/client/AuthorizationServiceWebClient), with the JSON shapes of
    its model classes (RoleResponse, PermissionDetailsResponse, CustomAttributeConfiguration, Scope). auth-manager
    reads them at startup and every 5 minutes, so edits here reach WMS within 5 minutes (or restart WMS).
  * GET /wms/api/v1/users: Quince's WMS users API, which WMS's UserAccessHttpClient reads for user lists (operational
    groups, supervisor pickers) and the inactivity job.
  * /                 a small page to edit permissions, roles, users, and to see what each user can do.
  * /mock/api/...     the same as a REST API, for scripts and tests (see README.md).

The WMS rules it copies (as committed): permissions fulfillment.wms.operate / supervise / system, no hierarchy;
a permission counts in a warehouse when one role both grants it and names the warehouse in its WAREHOUSE attribute
(one id per value, "*" = every warehouse); system is for service users only, on endpoints without a warehouse check.

What it does not do: sign anyone in. Tokens still come from Cognito; a user's Quince role ids reach the token through
the Cognito user's custom:role_ids attribute and pretoken_lambda.py. "Sync to Cognito" in the page (or
POST /mock/api/users/<email>/sync-cognito) writes those attributes with the aws CLI (needs POOL_ID and AWS credentials).

State lives in mock-state.json (created from mock-roles.json on first start; git-ignored).
"""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
SEED_FILE = os.path.join(HERE, "mock-roles.json")
STATE_FILE = os.path.join(HERE, "mock-state.json")
PAGE_FILE = os.path.join(HERE, "mock-ui.html")
PORT = int(os.environ.get("PORT", "8095"))
# 127.0.0.1 on a laptop; a host such as Render needs HOST=0.0.0.0 (render.yaml sets it).
HOST = os.environ.get("HOST", "127.0.0.1")

PREFIX = "fulfillment.wms."
# WmsPermissions: every action, in the order WMS reports them, and the ones people can hold (system is services only).
ACTIONS = ["operate", "supervise", "system"]
PEOPLE_ACTIONS = ["operate", "supervise"]
WAREHOUSE_ATTRIBUTE = "WAREHOUSE"  # WmsAuthProperties.warehouseAttribute / WmsPermissions.WAREHOUSE_ATTRIBUTE
ALL_WAREHOUSES = "*"  # WmsAuthProperties.allWarehousesValue

LOCK = threading.Lock()
REQUEST_LOG = []  # recent calls from auth-manager


# ── state ─────────────────────────────────────────────────────────────────────────────────────────────────────────

def load_state():
    if not os.path.exists(STATE_FILE):
        shutil.copyfile(SEED_FILE, STATE_FILE)
    with open(STATE_FILE) as f:
        return normalize(json.load(f))


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(normalize(state), f, indent=2)
    os.replace(tmp, STATE_FILE)


def normalize(state):
    state.pop("_comment", None)
    for key in ("warehouses", "permissions", "roles", "users", "customAttributeConfigurations", "dataScopes"):
        state.setdefault(key, [])
    for role in state["roles"]:
        role["id"] = int(role["id"])
        role.setdefault("permissionNames", [])
        role.setdefault("warehouseIds", [])
        role["warehouseIds"] = [str(s).strip() for s in role["warehouseIds"] if str(s).strip()]
    for perm in state["permissions"]:
        perm["id"] = int(perm["id"])
    for user in state["users"]:
        user["email"] = user["email"].strip()
        user.setdefault("active", True)
        user["roleIds"] = [int(r) for r in user.get("roleIds", [])]
        user.setdefault("service", False)
        user.setdefault("serviceGlobalAccess", False)
        user["servicePermissionIds"] = [int(p) for p in user.get("servicePermissionIds", [])]
        user.setdefault("note", "")
    # Quince's user id (not the WMS user id): stable once given
    for user in state["users"]:
        if not user.get("id"):
            user["id"] = next_id([u for u in state["users"] if u.get("id")], 1001)
        user["id"] = int(user["id"])
    return state


def next_id(items, start):
    return max([start - 1] + [int(i["id"]) for i in items]) + 1


# ── what auth-manager receives ────────────────────────────────────────────────────────────────────────────────────

def role_response(role):
    return {
        "id": role["id"],
        "name": role["name"],
        "permissionNames": role["permissionNames"],
        # One WAREHOUSE attribute per warehouse: auth-manager compares each value as a whole (no comma splitting).
        "customAttributes": [{"key": WAREHOUSE_ATTRIBUTE, "value": s} for s in role["warehouseIds"]],
        "createdAt": "2026-12-16T00:00:00Z",
        "createdBy": "mock",
    }


def query_names(query):
    raw = parse_qs(query).get("permissionNames", [])
    return {n.strip() for part in raw for n in part.split(",") if n.strip()}


# ── what WMS and @Authorize will decide (same rules as WmsPermissionResolver and auth-manager's RoleAttributeCheck) ─

def roles_by_id(state):
    return {r["id"]: r for r in state["roles"]}


def warehouse_ids(state):
    return [w["id"] for w in state["warehouses"]]


def warehouse_label(state, wh):
    return next((w.get("label", "") for w in state["warehouses"] if w["id"] == wh), "")


def user_roles(state, user):
    by_id = roles_by_id(state)
    return [by_id[i] for i in user["roleIds"] if i in by_id]


def permission_ids(state):
    return {p["name"]: p["id"] for p in state["permissions"]}


def wms_permissions(state, user):
    """What WmsPermissionResolver gives the caller, i.e. /api/session/me (the UI's warehouse switcher and screens):
    a person holds, per warehouse, every action granted by one of their roles that names the warehouse; each WAREHOUSE
    value is one warehouse (no comma splitting, as auth-manager compares it whole) and "*" expands to every warehouse.
    A service holds its actions in every warehouse: all of them with global access, else those of its permission ids."""
    if user["service"]:
        if user["serviceGlobalAccess"]:
            granted = list(ACTIONS)
        else:
            ids = permission_ids(state)
            granted = [a for a in ACTIONS if ids.get(PREFIX + a) in user["servicePermissionIds"]]
        return {"warehousePermissions": {}, "globalPermissions": granted}
    per_wh = {}
    for action in ACTIONS:
        for r in user_roles(state, user):
            if PREFIX + action not in r["permissionNames"]:
                continue
            for value in r["warehouseIds"]:
                for wh in (warehouse_ids(state) if value == ALL_WAREHOUSES else [value]):
                    actions = per_wh.setdefault(wh, [])
                    if action not in actions:
                        actions.append(action)
    return {"warehousePermissions": {wh: per_wh[wh] for wh in sorted(per_wh)}, "globalPermissions": []}


def values_match(role_value, request_value):
    """auth-manager BaseAttributeCheckStrategy.compareValues: '*', equal ignoring case, or equal as numbers."""
    if role_value == ALL_WAREHOUSES or role_value == request_value:
        return True
    if role_value.lower() == request_value.lower():
        return True
    try:
        return float(role_value) == float(request_value)
    except ValueError:
        return False


def authorize(state, user, action, warehouse=None):
    """The decision for a WMS endpoint needing fulfillment.wms.<action> (with a warehouse = it checks the warehouseId
    header). People: auth-manager's @Authorize (a role in the token grants it; with a warehouse, one of those roles has a
    matching WAREHOUSE), then WMS's warehouse check. Services skip @Authorize's role checks; they are checked against
    their own permissions only if Quince's serviceUserPermissionCheckEnabled is on, which is what is shown here."""
    permission = PREFIX + action
    if action == "system" and warehouse is not None:
        return {"allowed": None, "reason": "system endpoints have no warehouse check"}
    if user["service"]:
        held = wms_permissions(state, user)["globalPermissions"]
        if user["serviceGlobalAccess"]:
            return {"allowed": True, "reason": "service with global access"}
        if action in held:
            return {"allowed": True, "reason": f"service holds permission id {permission_ids(state).get(permission)}"}
        if warehouse is not None and not held:
            return {"allowed": False, "reason": "service has no WMS permission: WMS's warehouse check refuses it"}
        return {"allowed": False, "reason": f"service lacks {permission} (allowed anyway while Quince's "
                                            f"serviceUserPermissionCheckEnabled is off)"}
    granting = [r for r in user_roles(state, user) if permission in r["permissionNames"]]
    if not granting:
        return {"allowed": False, "reason": f"no role of the user grants {permission}"}
    if warehouse is None:
        return {"allowed": True, "reason": "granted by role " + ", ".join(str(r["id"]) for r in granting)}
    for r in granting:
        for wh in r["warehouseIds"]:
            if values_match(wh, str(warehouse)):
                return {"allowed": True, "reason": f"role {r['id']} grants it with WAREHOUSE {wh}"}
    return {"allowed": False, "reason": f"roles granting {permission} ({', '.join(str(r['id']) for r in granting)}) "
                                        f"have no WAREHOUSE matching {warehouse}"}


def access(state, user):
    matrix = {wh: {action: authorize(state, user, action, wh) for action in PEOPLE_ACTIONS}
              for wh in warehouse_ids(state)}
    no_wh = {action: authorize(state, user, action) for action in ACTIONS}
    return {"email": user["email"], "tokenClaims": token_claims(user), "wms": wms_permissions(state, user),
            "authorize": {"withWarehouseCheck": matrix, "withoutWarehouseCheck": no_wh}}


def token_claims(user):
    """The claims pretoken_lambda.py puts in the user's ID token from their Cognito attributes."""
    claims = {}
    if user["roleIds"]:
        claims["authClaims:roleIds"] = ",".join(str(i) for i in user["roleIds"])
    if user["service"]:
        claims["is_service_user"] = "1"
        if user["serviceGlobalAccess"]:
            claims["authClaims:serviceUserHasGlobalAccess"] = "1"
        if user["servicePermissionIds"]:
            claims["authClaims:serviceUserPermissionIds"] = ",".join(str(i) for i in user["servicePermissionIds"])
    return claims


def cognito_attributes(user):
    """Cognito custom attributes pretoken_lambda.py turns into the claims above (empty value clears one)."""
    return {
        "custom:role_ids": ",".join(str(i) for i in user["roleIds"]),
        "custom:is_service_user": "1" if user["service"] else "0",
        "custom:service_global": "1" if user["service"] and user["serviceGlobalAccess"] else "0",
        "custom:service_perm_ids": ",".join(str(i) for i in user["servicePermissionIds"]) if user["service"] else "",
    }


def wms_users(state):
    """Quince's WMS users API (GET /wms/api/v1/users), newest first, as WMS's UserAccessHttpClient reads it: one entry
    per person and warehouse, role ADMIN where they hold supervise (WMS maps it to operate + supervise) and OPERATOR
    where they hold only operate, warehouseId null for an all-warehouses ("*") role. Services are not listed.
    Unlike the real API, which shows only a user's first warehouse, this lists every warehouse so multi-warehouse
    users can be tested; WMS merges the entries per email either way."""
    entries = []
    for user in reversed(state["users"]):
        if user["service"]:
            continue
        roles = user_roles(state, user)
        everywhere = [a for a in PEOPLE_ACTIONS if any(PREFIX + a in r["permissionNames"] and ALL_WAREHOUSES in r["warehouseIds"]
                                                        for r in roles)]
        held = wms_permissions(state, user)["warehousePermissions"]
        rows = [(None, everywhere)] if everywhere else [(wh, acts) for wh, acts in held.items()]
        for wh, acts in rows:
            if not acts:
                continue
            entries.append({"id": user["id"], "email": user["email"], "role": "ADMIN" if "supervise" in acts else "OPERATOR",
                            "warehouseId": int(wh) if wh and wh.isdigit() else wh,
                            "warehouseName": warehouse_label(state, wh) if wh else None,
                            "isActive": bool(user["active"]), "createdAt": "2026-12-17T00:00:00", "createdBy": "mock"})
    return entries


# WMS role -> the Quince permissions a role for it grants (no hierarchy: a supervisor also operates).
WMS_ROLE_PERMISSIONS = {
    "OPERATOR": [PREFIX + "operate"],
    "SUPERVISOR": [PREFIX + "operate", PREFIX + "supervise"],
    "ADMIN": [PREFIX + "operate", PREFIX + "supervise"],
}


def add_wms_user(state, body):
    """One step to give a person WMS access: creates the user if new, finds or creates the Quince role for the WMS role in
    those warehouses ("*" = every warehouse) and gives it to the user, so they appear in GET /wms/api/v1/users (what WMS's
    account client reads for operational groups and supervisor pickers) and their token passes the same checks."""
    email = (body.get("email") or "").strip()
    if not email:
        raise ApiError(400, "'email' is required")
    role = (body.get("role") or "OPERATOR").strip().upper()
    if role not in WMS_ROLE_PERMISSIONS:
        raise ApiError(400, f"role must be one of {', '.join(WMS_ROLE_PERMISSIONS)}")
    warehouses = body.get("warehouseIds") or []
    if isinstance(warehouses, str):
        warehouses = warehouses.split(",")
    warehouses = sorted({str(w).strip() for w in warehouses if str(w).strip()})
    if not warehouses:
        raise ApiError(400, "'warehouseIds' is required (warehouse ids, or [\"*\"] for every warehouse)")
    if ALL_WAREHOUSES in warehouses:
        warehouses = [ALL_WAREHOUSES]
    # unknown warehouse ids are added to the warehouse list, so "*" and the page know them
    for wh in warehouses:
        if wh != ALL_WAREHOUSES and wh not in warehouse_ids(state):
            state["warehouses"].append({"id": wh, "label": ""})
    for name in WMS_ROLE_PERMISSIONS[role]:
        if name not in {p["name"] for p in state["permissions"]}:
            state["permissions"].append({"id": next_id(state["permissions"], 901), "name": name})
    perms = WMS_ROLE_PERMISSIONS[role]
    quince_role = next((r for r in state["roles"]
                        if sorted(r["permissionNames"]) == sorted(perms) and sorted(r["warehouseIds"]) == warehouses), None)
    if quince_role is None:
        where = "all warehouses" if warehouses == [ALL_WAREHOUSES] else ", ".join(
            (warehouse_label(state, w) or w) for w in warehouses)
        quince_role = {"id": next_id(state["roles"], 101), "name": f"{role.title()} - {where}",
                       "permissionNames": list(perms), "warehouseIds": warehouses}
        state["roles"].append(quince_role)
    user = next((u for u in state["users"] if u["email"].lower() == email.lower()), None)
    if user is None:
        user = {"email": email, "roleIds": [], "note": body.get("note", "")}
        state["users"].append(user)
    if user.get("service"):
        raise ApiError(400, f"{email} is a service user; WMS user lists are for people")
    if quince_role["id"] not in user["roleIds"]:
        user["roleIds"].append(quince_role["id"])
    if "active" in body:
        user["active"] = bool(body["active"])
    normalize(state)
    return {"user": user, "role": quince_role}


def warnings(state):
    out = []
    names = {p["name"] for p in state["permissions"]}
    wh = set(warehouse_ids(state))
    by_id = roles_by_id(state)
    for name in sorted(names - {PREFIX + a for a in ACTIONS}):
        if name.startswith(PREFIX):
            out.append(f"permission {name} is not used by WMS (it has operate, supervise and system)")
    people_roles = {i for u in state["users"] if not u["service"] for i in u["roleIds"]}
    for r in state["roles"]:
        perms = set(r["permissionNames"])
        tag = f"role {r['id']} ({r['name']})"
        for p in perms - names:
            out.append(f"{tag}: permission {p} is not in the permission list")
        if PREFIX + "supervise" in perms and PREFIX + "operate" not in perms:
            out.append(f"{tag}: grants supervise without operate; there is no hierarchy, so operator screens and the "
                       f"warehouse list give 403")
        if PREFIX + "system" in perms and r["id"] in people_roles:
            out.append(f"{tag}: grants system to a person; system is for service users only (it opens the endpoints "
                       f"other services call)")
        if perms & {PREFIX + "operate", PREFIX + "supervise"} and not r["warehouseIds"]:
            out.append(f"{tag}: has no WAREHOUSE, so it passes no warehouse-checked endpoint")
        for s in r["warehouseIds"]:
            if "," in s:
                out.append(f"{tag}: WAREHOUSE '{s}' has a comma; auth-manager compares it as one string (never matches). "
                           f"Use one warehouse per entry")
            elif s != ALL_WAREHOUSES and wh and s not in wh:
                out.append(f"{tag}: WAREHOUSE {s} is not in the warehouse list")
    for u in state["users"]:
        for i in u["roleIds"]:
            if i not in by_id:
                out.append(f"user {u['email']}: role {i} does not exist")
        if u["service"]:
            if not u["serviceGlobalAccess"] and not wms_permissions(state, u)["globalPermissions"]:
                out.append(f"user {u['email']}: service without global access or a WMS permission id; WMS's warehouse "
                           f"check refuses it on warehouse endpoints")
        elif not any(PREFIX + "operate" in r["permissionNames"] for r in user_roles(state, u)):
            out.append(f"user {u['email']}: no role grants operate, so /api/session/me and the warehouse list give 403")
    configs = [c for c in state["customAttributeConfigurations"] if c["name"] == WAREHOUSE_ATTRIBUTE]
    if not configs:
        out.append("no WAREHOUSE custom-attribute configuration: auth-manager denies every warehouse-checked endpoint")
    for c in configs:
        if c.get("identificationPath") != "role." + WAREHOUSE_ATTRIBUTE:
            out.append(f"WAREHOUSE configuration: identificationPath should be role.{WAREHOUSE_ATTRIBUTE} (a role attribute)")
        if c.get("userType"):
            out.append(f"WAREHOUSE configuration: userType {c['userType']} makes auth-manager skip the warehouse check for "
                       f"other users (it calls only @onequince.com emails INTERNAL); leave it null")
    return out


def cognito_commands(user):
    """aws CLI calls that set the user's attributes (JSON form, since role ids contain commas) and remove empty ones."""
    pool = os.environ.get("POOL_ID") or "<POOL_ID>"
    region = ["--region", os.environ["AWS_REGION"]] if os.environ.get("AWS_REGION") else []
    attrs = cognito_attributes(user)
    to_set = [{"Name": k, "Value": v} for k, v in attrs.items() if v]
    to_clear = [k for k, v in attrs.items() if not v]
    cmds = [["aws", "cognito-idp", "admin-update-user-attributes", "--user-pool-id", pool, "--username", user["email"],
             "--user-attributes", json.dumps(to_set)] + region]
    if to_clear:
        cmds.append(["aws", "cognito-idp", "admin-delete-user-attributes", "--user-pool-id", pool,
                     "--username", user["email"], "--user-attribute-names", *to_clear] + region)
    return cmds


def shell_text(cmds):
    return "\n".join(" ".join(shlex.quote(part) for part in cmd) for cmd in cmds)


def sync_cognito(user):
    cmds = cognito_commands(user)
    shown = shell_text(cmds)
    if not os.environ.get("POOL_ID"):
        return {"ok": False, "command": shown, "output": "POOL_ID is not set; run the commands yourself or start the "
                                                          "mock with POOL_ID=<your test pool id>"}
    if not shutil.which("aws"):
        return {"ok": False, "command": shown, "output": "aws CLI not found"}
    outputs = []
    for cmd in cmds:
        try:
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            return {"ok": False, "command": shown, "output": "aws CLI timed out"}
        text = (done.stdout + done.stderr).strip()
        # Deleting an attribute the user never had is not an error worth stopping for.
        if done.returncode != 0 and not (cmd[2] == "admin-delete-user-attributes" and "does not exist" in text):
            return {"ok": False, "command": shown, "output": text}
        if text:
            outputs.append(text)
    return {"ok": True, "command": shown,
            "output": "\n".join(outputs) or "updated; the user gets the new roles with their next token (sign in again)"}


# ── HTTP ──────────────────────────────────────────────────────────────────────────────────────────────────────────

class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def require(body, *keys):
    for k in keys:
        if k not in body or body[k] in (None, ""):
            raise ApiError(400, f"'{k}' is required")


class Handler(BaseHTTPRequestHandler):
    server_version = "QuinceAuthzMock/3"

    # Quince endpoints (read by auth-manager) ──────────────────────────────────────────────
    def quince(self, path, query):
        state = load_state()
        REQUEST_LOG.append({"time": time.strftime("%H:%M:%S"), "path": path, "query": unquote(query)})
        del REQUEST_LOG[:-50]
        if path == "/authorization-service/role/roles-by-permission-names":
            wanted = query_names(query)
            return [role_response(r) for r in state["roles"] if wanted & set(r["permissionNames"])]
        if path == "/authorization-service/permission/by-names":
            wanted = query_names(query)
            return [{"id": p["id"], "name": p["name"], "s2sEndUserValidationOptional": False}
                    for p in state["permissions"] if p["name"] in wanted]
        if path == "/authorization-service/custom-attribute-configuration":
            return state["customAttributeConfigurations"]
        if path == "/authorization-service/data-scope":
            return state["dataScopes"]
        raise ApiError(404, "unknown authorization-service path")

    # Quince's WMS users API (read by WMS's UserAccessHttpClient) ──────────────────────
    def users_api(self, path):
        state = load_state()
        REQUEST_LOG.append({"time": time.strftime("%H:%M:%S"), "path": path, "query": ""})
        del REQUEST_LOG[:-50]
        entries = wms_users(state)
        rest = path[len("/wms/api/v1/users"):].strip("/")
        if rest:
            entries = [e for e in entries if str(e["id"]) == rest]
            if not entries:
                return {"success": False, "data": None, "error": f"user {rest} not found"}
            return {"success": True, "data": entries[0], "error": None}
        return {"success": True, "data": entries, "error": None}

    # Admin API ──────────────────────────────────────────────────────────────────────────────
    def admin(self, method, parts, query, body):
        with LOCK:
            state = load_state()
            q = {k: v[0] for k, v in parse_qs(query).items()}
            res = parts[0] if parts else ""
            key = unquote(parts[1]) if len(parts) > 1 else None
            sub = parts[2] if len(parts) > 2 else None

            if res == "state" and method == "GET":
                return {**state, "warnings": warnings(state)}
            if res == "state" and method == "PUT":
                save_state(body)
                return {"ok": True}
            if res == "reset" and method == "POST":
                shutil.copyfile(SEED_FILE, STATE_FILE)
                return {"ok": True}
            if res == "requests" and method == "GET":
                return list(reversed(REQUEST_LOG))
            if res == "warnings" and method == "GET":
                return warnings(state)
            if res == "wms-users" and method == "GET":
                return wms_users(state)
            if res == "wms-users" and method == "POST":
                result = add_wms_user(state, body)
                save_state(state)
                return result

            if res in ("permissions", "roles", "warehouses"):
                items = state[res]
                if method == "POST":
                    if res == "permissions":
                        require(body, "name")
                        if not body["name"].startswith("fulfillment.") or body["name"].count(".") != 2:
                            raise ApiError(400, "permission names look like fulfillment.<resource>.<action>")
                        item = {"id": int(body.get("id") or next_id(items, 901)), "name": body["name"]}
                    elif res == "roles":
                        require(body, "name")
                        item = {"id": int(body.get("id") or next_id(items, 101)), "name": body["name"],
                                "permissionNames": body.get("permissionNames", []), "warehouseIds": body.get("warehouseIds", [])}
                    else:
                        require(body, "id")
                        item = {"id": str(body["id"]), "label": body.get("label", "")}
                    if any(str(i["id"]) == str(item["id"]) for i in items):
                        raise ApiError(409, f"{res[:-1]} {item['id']} exists")
                    items.append(item)
                    save_state(state)
                    return item
                found = [i for i in items if str(i["id"]) == str(key)]
                if not found:
                    raise ApiError(404, f"{res[:-1]} {key} not found")
                if method == "PUT":
                    found[0].update({k: v for k, v in body.items() if k != "id"})
                    save_state(state)
                    return found[0]
                if method == "DELETE":
                    items.remove(found[0])
                    if res == "roles":
                        for u in state["users"]:
                            u["roleIds"] = [i for i in u["roleIds"] if i != int(key)]
                    save_state(state)
                    return {"ok": True}

            if res == "users":
                users = state["users"]
                if method == "GET" and key is None:
                    return users
                if method == "POST" and key is None:
                    require(body, "email")
                    if any(u["email"] == body["email"].strip() for u in users):
                        raise ApiError(409, f"user {body['email']} exists")
                    users.append(body)
                    save_state(state)
                    return normalize(state)["users"][-1]
                found = [u for u in users if u["email"] == key]
                if not found:
                    raise ApiError(404, f"user {key} not found")
                user = found[0]
                if method == "GET" and sub is None:
                    return user
                if method == "GET" and sub == "access":
                    return access(state, user)
                if method == "GET" and sub == "sync-cognito":
                    return {"command": shell_text(cognito_commands(user))}
                if method == "POST" and sub == "sync-cognito":
                    return sync_cognito(user)
                if method == "PUT" and sub is None:
                    user.update({k: v for k, v in body.items() if k != "email"})
                    save_state(state)
                    return user
                if method == "DELETE" and sub is None:
                    users.remove(user)
                    save_state(state)
                    return {"ok": True}

            if res == "check" and method == "GET":
                require(q, "email", "action")
                found = [u for u in state["users"] if u["email"] == q["email"]]
                if not found:
                    raise ApiError(404, f"user {q['email']} not found")
                return authorize(state, found[0], q["action"], q.get("warehouse"))
        raise ApiError(404, "unknown mock API path")

    # plumbing ───────────────────────────────────────────────────────────────────────────────
    def handle_any(self, method):
        url = urlparse(self.path)
        try:
            if url.path.startswith("/authorization-service/") and method == "GET":
                return self.send_json(200, self.quince(url.path, url.query))
            if url.path.startswith("/wms/api/v1/users") and method == "GET":
                return self.send_json(200, self.users_api(url.path))
            if url.path in ("/", "/index.html") and method == "GET":
                with open(PAGE_FILE, "rb") as f:
                    return self.send_bytes(200, f.read(), "text/html; charset=utf-8")
            if url.path.startswith("/mock/api/"):
                body = {}
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    try:
                        body = json.loads(self.rfile.read(length))
                    except json.JSONDecodeError:
                        raise ApiError(400, "body is not JSON")
                parts = [p for p in url.path[len("/mock/api/"):].split("/") if p]
                return self.send_json(200, self.admin(method, parts, url.query, body))
            raise ApiError(404, "not found")
        except ApiError as e:
            return self.send_json(e.status, {"error": str(e)})
        except Exception as e:  # keep the mock up on a bad edit
            return self.send_json(500, {"error": f"{type(e).__name__}: {e}"})

    def send_json(self, status, body):
        return self.send_bytes(status, json.dumps(body).encode(), "application/json")

    def send_bytes(self, status, payload, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_PUT(self):
        self.handle_any("PUT")

    def do_DELETE(self):
        self.handle_any("DELETE")

    def log_message(self, fmt, *args):
        if not re.search(r'"GET /mock/api/(state|requests)', fmt % args):
            sys.stderr.write("[mock-authz] %s\n" % (fmt % args))


if __name__ == "__main__":
    load_state()  # fail fast on a bad seed or state file
    print(f"Quince mock on http://{HOST}:{PORT}  (state: {STATE_FILE})", flush=True)
    print(f"  WMS: AUTHORIZATION_SERVICE_BASE_URL=<this URL>  QUINCE_USER_ACCESS_BASE_URL=<this URL>", flush=True)
    for w in warnings(load_state()):
        print("  warning:", w, flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
