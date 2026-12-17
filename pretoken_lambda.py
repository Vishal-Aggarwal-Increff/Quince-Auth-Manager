"""
Cognito "Pre token generation" trigger (event version V1_0, Python 3.12) for the local test pool.
Quince's Cognito puts the user's Quince role ids in the ID token as authClaims:roleIds; this does the same from the
user's custom attributes, which the local role-manager mock writes ("Sync to Cognito"):
  custom:role_ids         -> authClaims:roleIds                      (comma-separated role ids)
  custom:is_service_user  -> is_service_user = "1"                   (a calling service, not a person)
  custom:service_global   -> authClaims:serviceUserHasGlobalAccess   ("1": the service may act in every warehouse)
  custom:service_perm_ids -> authClaims:serviceUserPermissionIds     (comma-separated permission ids)
Test only.
"""


def lambda_handler(event, context):
    attributes = event.get("request", {}).get("userAttributes", {})
    claims = {}
    role_ids = (attributes.get("custom:role_ids") or "").strip()
    if role_ids:
        claims["authClaims:roleIds"] = role_ids
    if attributes.get("custom:is_service_user") == "1":
        claims["is_service_user"] = "1"
        if attributes.get("custom:service_global") == "1":
            claims["authClaims:serviceUserHasGlobalAccess"] = "1"
        permission_ids = (attributes.get("custom:service_perm_ids") or "").strip()
        if permission_ids:
            claims["authClaims:serviceUserPermissionIds"] = permission_ids
    event.setdefault("response", {})["claimsOverrideDetails"] = {"claimsToAddOrOverride": claims}
    return event
