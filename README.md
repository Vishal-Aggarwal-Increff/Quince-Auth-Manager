# Quince-Auth-Manager

A stand-in for Quince's **authorization service** and its **WMS users API**, so you can test WMS's Quince auth on
your laptop or on Render: permissions, roles, warehouses (`WAREHOUSE`), user lists, and what each test user can do.

Test data only. Never deploy. Python 3.9+, standard library only.

## What runs where

| Piece | Who provides it locally |
|---|---|
| Sign-in, ID tokens | **Cognito**: your test pool (`setup-aws.sh`) |
| Pools auth-manager trusts | **AppConfig**: your account (`setup-aws.sh`) |
| Role ids in the token (`authClaims:roleIds`, service claims) | `pretoken_lambda.py`, from the user's Cognito attributes |
| Roles, permissions, `WAREHOUSE`, permission ids | **this mock** (`mock-authorization-service.py`) |
| WMS user lists (who can work in a warehouse) | **this mock**: `GET /wms/api/v1/users` |

auth-manager calls the mock's four endpoints at WMS startup and every 5 minutes:
- `GET /authorization-service/role/roles-by-permission-names`
- `GET /authorization-service/permission/by-names`
- `GET /authorization-service/custom-attribute-configuration`
- `GET /authorization-service/data-scope`

WMS's `UserAccessHttpClient` calls `GET /wms/api/v1/users` for user lists (operational groups, supervisor pickers)
and the inactivity job, at most once a minute.

## Start locally

```bash
python3 mock-authorization-service.py
# open http://localhost:8095   (PORT=... for another port)
```

Then point the WMS backend at it (`setup-aws.sh` writes both into `quince-local.env`):

```bash
export AUTHORIZATION_SERVICE_BASE_URL=http://localhost:8095
export QUINCE_USER_ACCESS_BASE_URL=http://localhost:8095
```

`POOL_ID` is only needed for the page's **Sync to Cognito** button, which uses your aws CLI credentials. Without it, the
page shows the aws commands for you to run.

To let the page's **Sync to Cognito** button run the commands itself:
`POOL_ID=<your test pool id> AWS_REGION=ap-south-1 python3 mock-authorization-service.py`.

## Deploy on Render

`render.yaml` describes one free web service: no build step, `python3 mock-authorization-service.py`, `HOST=0.0.0.0`
(Render sets `PORT`).

1. In Render: **New → Blueprint**, pick this repo (or **New → Web Service** with the same start command and
   `HOST=0.0.0.0`).
2. Point the WMS backend at the service URL:
   ```bash
   export AUTHORIZATION_SERVICE_BASE_URL=https://<your-service>.onrender.com
   export QUINCE_USER_ACCESS_BASE_URL=https://<your-service>.onrender.com
   ```

Things to know on Render:
- **State resets** on every restart or deploy (the disk is not kept): the service starts again from `mock-roles.json`.
  Put the roles, users and warehouses you need in `mock-roles.json` and push, or re-apply them with
  `PUT /mock/api/state` after a restart.
- **Free services sleep** after about 15 minutes without traffic; the first call after that takes up to a minute.
  auth-manager calls every 5 minutes while WMS runs, which keeps it awake.
- **No sign-in on the page or the admin API:** anyone with the URL can change roles. Use it only for test
  environments, never one with real users.
- **Sync to Cognito** can't run there (no aws CLI or credentials); the page shows the commands to run yourself.

## Typical test

1. **Warehouses:** put your local DB's real warehouse ids in the Warehouses table. The seed uses 1200066249 (A) and
   1200066371 (B).
2. **Users:** edit a user (email = their Cognito username), tick roles, Save. Then **Sync to Cognito**, and sign in to
   WMS again, so the new token carries the role ids.
3. **Access:** click **Access** on the user to see three things:
   - the token claims they will have;
   - what WMS shows (`WmsPermissionResolver` → `/api/session/me`: permissions per warehouse, the switcher badge);
   - the result for WMS endpoints per warehouse and permission (✓ 200 / ✗ 403, hover for the reason).
4. **User lists:** the **WMS users API** panel shows what WMS's user lists receive. Use **Add WMS user** there to
   add a person in one step: email, role (OPERATOR, SUPERVISOR or ADMIN) and warehouses (or all). The mock creates the
   user if needed, finds or creates the matching role (permissions + `WAREHOUSE`) and gives it to them, so they appear
   in `GET /wms/api/v1/users` and their token passes the same checks. WMS lists a user only once they have signed in to
   WMS (that creates their WMS user id).
5. **Changing a role:** WMS picks it up within 5 minutes, or restart the backend.
6. **Warnings:** the yellow box flags setups that break WMS:
   - supervise without operate (no hierarchy: operator screens and the warehouse list give 403);
   - system on a person's role (system is for service users only);
   - roles without `WAREHOUSE`, a comma inside one `WAREHOUSE` value (auth-manager never matches it);
   - users without operate (they get 403 on `/api/session/me`);
   - a service without global access or any WMS permission;
   - a `WAREHOUSE` configuration with a `userType` (auth-manager would skip the warehouse check for other users).

## Seed users

| User | Roles | Expect |
|---|---|---|
| operator@wms.local | 101 | operate in A |
| supervisor@wms.local | 102 | operate + supervise in A |
| multi@wms.local | 101, 104 | operate in A; operate + supervise in B; supervise endpoints in A give 403 |
| superadmin@wms.local | 109 | operate + supervise in every warehouse (`WAREHOUSE=*`) |
| left@wms.local | 105 | operate in B, but inactive in Quince: left out of WMS user lists |
| oms-service | service, global access | operate, supervise and system in every warehouse (like OMS) |
| notification-service | service, permission 909 | only system: the endpoints other services call (event forwards) |

The emails are placeholders. Create those users in your pool, or change the emails to your real test users.

State is kept in `mock-state.json` (git-ignored). **Reset to seed** reloads `mock-roles.json`.

## REST API (for scripts and tests)

```
GET    /mock/api/state                               everything + warnings
PUT    /mock/api/state                               replace everything (same JSON as mock-roles.json)
POST   /mock/api/reset                               back to mock-roles.json
GET    /mock/api/warnings
GET    /mock/api/requests                            recent calls from WMS
GET    /mock/api/wms-users                           what GET /wms/api/v1/users returns
POST   /mock/api/wms-users          {"email", "role": "OPERATOR|SUPERVISOR|ADMIN", "warehouseIds": ["<id>", ...] or ["*"], "active"?}
                                    add a person to WMS in one step (creates the user and the matching role if needed)

POST   /mock/api/permissions        {"id"?, "name"}
DELETE /mock/api/permissions/<id>
POST   /mock/api/roles              {"id"?, "name", "permissionNames": [...], "warehouseIds": [...]}
PUT    /mock/api/roles/<id>         any of name / permissionNames / warehouseIds
DELETE /mock/api/roles/<id>
POST   /mock/api/warehouses         {"id", "label"}
PUT    /mock/api/warehouses/<id>    {"label"}
DELETE /mock/api/warehouses/<id>

GET    /mock/api/users
POST   /mock/api/users              {"email", "roleIds": [...], "service"?, "serviceGlobalAccess"?, "servicePermissionIds"?, "active"?, "note"?}
PUT    /mock/api/users/<email>      any of the above but email
DELETE /mock/api/users/<email>
GET    /mock/api/users/<email>/access          token claims, WMS permissions, endpoint matrix
GET    /mock/api/users/<email>/sync-cognito    the aws commands (not run)
POST   /mock/api/users/<email>/sync-cognito    runs them (needs POOL_ID + aws credentials)

GET    /mock/api/check?email=<e>&action=operate|supervise|system[&warehouse=<id>]
       → {"allowed": true|false|null, "reason": ...}

GET    /wms/api/v1/users                             Quince's WMS users API (as WMS reads it)
GET    /wms/api/v1/users/<id>                        one user by Quince user id
```

Examples:
```bash
curl 'localhost:8095/mock/api/check?email=multi@wms.local&action=supervise&warehouse=1200066371'
curl -X POST localhost:8095/mock/api/wms-users -H 'Content-Type: application/json' \
  -d '{"email":"picker1@wms.local","role":"OPERATOR","warehouseIds":["1200066249"]}'
```

## The rules it copies

These come from auth-manager 2.6.3 and WMS (`WmsPermissions`, `WmsPermissionResolver`, `UserAccessHttpClient`):

- **Permissions:** `fulfillment.wms.operate`, `fulfillment.wms.supervise`, `fulfillment.wms.system`. There is no
  hierarchy: a supervisor role grants operate and supervise. system is for service users only, on endpoints no screen
  calls (OMS notifications, event forwards); those endpoints have no warehouse check.
- **@Authorize** passes when a role in the token grants `fulfillment.wms.<action>`.
  - With a warehouse check, one of **those same roles** must have a `WAREHOUSE` equal to the `warehouseId` header: `*`,
    the same text ignoring case, or the same number.
  - Each value is compared whole; there's no comma splitting.
  - Services skip the role checks; they are checked against their own permissions only if Quince's
    `serviceUserPermissionCheckEnabled` is on (the page shows that case).
- **WMS permissions** (`/api/session/me`, the UI's switcher and screens):
  - a person holds, in each `WAREHOUSE` of a role, every permission that role grants; `*` expands to every warehouse;
    permissions add up across roles.
  - A service holds its permissions in every warehouse: all three with global access, otherwise those of its
    permission ids (e.g. 909 gives system).
- **WMS users API:** one entry per person and warehouse; `role` is `ADMIN` where they hold supervise (WMS reads it as
  operate + supervise) and `OPERATOR` where they hold only operate; `warehouseId: null` for an all-warehouses role.
  Services are not listed. The real API shows only a user's first warehouse; the mock lists every one so
  multi-warehouse users can be tested (WMS merges the entries either way).
- **Role names** are never used by auth-manager or WMS; only ids, permissions and `WAREHOUSE` matter.

`setup-aws.sh` creates the Cognito attributes `custom:role_ids`, `custom:is_service_user`, `custom:service_global` and
`custom:service_perm_ids` that the Lambda turns into claims. After updating `pretoken_lambda.py`, re-run it (it updates
the Lambda code).
