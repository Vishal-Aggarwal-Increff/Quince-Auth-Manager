#!/usr/bin/env bash
# Creates, in your own AWS account, what Quince's auth-manager needs so WMS can run in quince mode on your laptop:
#   1. AppConfig  wms2-local-auth-manager / local / global-pool-config: the Cognito pools auth-manager trusts
#   2. a placeholder "customer" pool (auth-manager refuses to start with an empty customer pool list)
#   3. in the WMS test pool: custom attributes role_ids + is_service_user, a service app client (with secret) and a
#      service user that auth-manager signs in as at startup
#   4. a Lambda that copies custom:role_ids into the ID token as authClaims:roleIds (as Quince's Cognito does)
#   5. optionally gives your test user Quince role ids (see mock-roles.json)
# Writes the backend settings, including the service secrets, to quince-local.env (git-ignored, chmod 600).
# Safe to re-run: existing resources are reused. Test resources only.
#
#   POOL_ID=<pool id> ./setup-aws.sh                            # set up
#   POOL_ID=<pool id> ./setup-aws.sh you@example.com 101,104    # also give your user Quince roles 101 and 104 (see mock-roles.json)
set -euo pipefail

REGION="${AWS_REGION:-ap-south-1}"
POOL_ID="${POOL_ID:?set POOL_ID to your test Cognito user pool id}"
PREFIX="wms2-local"
TEST_USER="${1:-}"
TEST_ROLE_IDS="${2:-101}"
HERE="$(cd "$(dirname "$0")" && pwd)"
export AWS_REGION="$REGION" AWS_PAGER=""
aws() { command aws --region "$REGION" --output text "$@"; }
step() { echo; echo "== $*"; }

step "AWS identity"
aws sts get-caller-identity --query Arn
ACCOUNT=$(aws sts get-caller-identity --query Account)

step "1/5 Placeholder customer pool"
CUSTOMER_POOL=$(aws cognito-idp list-user-pools --max-results 60 --query "UserPools[?Name=='$PREFIX-customer-placeholder'].Id | [0]")
if [ "$CUSTOMER_POOL" = "None" ] || [ -z "$CUSTOMER_POOL" ]; then
  CUSTOMER_POOL=$(aws cognito-idp create-user-pool --pool-name "$PREFIX-customer-placeholder" --query UserPool.Id)
fi
echo "customer pool: $CUSTOMER_POOL"

step "2/5 Custom attributes on $POOL_ID"
for attr in role_ids is_service_user service_global service_perm_ids; do
  if aws cognito-idp describe-user-pool --user-pool-id "$POOL_ID" --query "UserPool.SchemaAttributes[?Name=='custom:$attr'].Name" | grep -q "custom:$attr"; then
    echo "custom:$attr exists"
  else
    aws cognito-idp add-custom-attributes --user-pool-id "$POOL_ID" \
      --custom-attributes "Name=$attr,AttributeDataType=String,Mutable=true,StringAttributeConstraints={MinLength=0,MaxLength=512}"
    echo "custom:$attr added"
  fi
done

step "3/5 Service app client and service user"
CLIENT_ID=$(aws cognito-idp list-user-pool-clients --user-pool-id "$POOL_ID" --max-results 60 --query "UserPoolClients[?ClientName=='$PREFIX-service'].ClientId | [0]")
if [ "$CLIENT_ID" = "None" ] || [ -z "$CLIENT_ID" ]; then
  CLIENT_ID=$(aws cognito-idp create-user-pool-client --user-pool-id "$POOL_ID" --client-name "$PREFIX-service" \
    --generate-secret --explicit-auth-flows ALLOW_USER_PASSWORD_AUTH ALLOW_REFRESH_TOKEN_AUTH \
    --token-validity-units IdToken=hours,AccessToken=hours,RefreshToken=days \
    --id-token-validity 1 --access-token-validity 1 --refresh-token-validity 1 --query UserPoolClient.ClientId)
fi
CLIENT_SECRET=$(aws cognito-idp describe-user-pool-client --user-pool-id "$POOL_ID" --client-id "$CLIENT_ID" --query UserPoolClient.ClientSecret)
SERVICE_USER="wms2-service@wms2-local.test"
if ! aws cognito-idp admin-get-user --user-pool-id "$POOL_ID" --username "$SERVICE_USER" >/dev/null 2>&1; then
  aws cognito-idp admin-create-user --user-pool-id "$POOL_ID" --username "$SERVICE_USER" --message-action SUPPRESS \
    --user-attributes Name=email,Value="$SERVICE_USER" Name=email_verified,Value=true Name=custom:is_service_user,Value=1 >/dev/null
fi
SERVICE_PASSWORD="Svc-$(openssl rand -hex 16)"
aws cognito-idp admin-set-user-password --user-pool-id "$POOL_ID" --username "$SERVICE_USER" --password "$SERVICE_PASSWORD" --permanent
SERVICE_SUB=$(aws cognito-idp admin-get-user --user-pool-id "$POOL_ID" --username "$SERVICE_USER" --query "UserAttributes[?Name=='sub'].Value | [0]")
echo "service client: $CLIENT_ID, service user: $SERVICE_USER ($SERVICE_SUB)"

step "4/5 Pre-token Lambda $PREFIX-pretoken"
ROLE_NAME="$PREFIX-pretoken-role"
if ! aws iam get-role --role-name "$ROLE_NAME" >/dev/null 2>&1; then
  aws iam create-role --role-name "$ROLE_NAME" --assume-role-policy-document \
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
  aws iam attach-role-policy --role-name "$ROLE_NAME" --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
  echo "waiting for the new IAM role to propagate"; sleep 12
fi
ROLE_ARN=$(aws iam get-role --role-name "$ROLE_NAME" --query Role.Arn)
ZIP="$HERE/pretoken.zip"
(cd "$HERE" && python3 -c "import zipfile; z=zipfile.ZipFile('pretoken.zip','w'); z.write('pretoken_lambda.py'); z.close()")
if aws lambda get-function --function-name "$PREFIX-pretoken" >/dev/null 2>&1; then
  aws lambda update-function-code --function-name "$PREFIX-pretoken" --zip-file "fileb://$ZIP" >/dev/null
else
  aws lambda create-function --function-name "$PREFIX-pretoken" --runtime python3.12 --handler pretoken_lambda.lambda_handler \
    --role "$ROLE_ARN" --zip-file "fileb://$ZIP" --timeout 5 >/dev/null
fi
LAMBDA_ARN=$(aws lambda get-function --function-name "$PREFIX-pretoken" --query Configuration.FunctionArn)
aws lambda add-permission --function-name "$PREFIX-pretoken" --statement-id cognito-invoke --action lambda:InvokeFunction \
  --principal cognito-idp.amazonaws.com --source-arn "arn:aws:cognito-idp:$REGION:$ACCOUNT:userpool/$POOL_ID" >/dev/null 2>&1 || true
echo "lambda: $LAMBDA_ARN"
echo "NOTE: attach it to the pool in the console (User pool > Extensions > Add Lambda trigger > Pre token generation, V1),"
echo "      not with update-user-pool, which resets every pool setting it is not given."

step "5/5 AppConfig $PREFIX-auth-manager / local / global-pool-config"
APP_ID=$(aws appconfig list-applications --query "Items[?Name=='$PREFIX-auth-manager'].Id | [0]")
if [ "$APP_ID" = "None" ] || [ -z "$APP_ID" ]; then APP_ID=$(aws appconfig create-application --name "$PREFIX-auth-manager" --query Id); fi
ENV_ID=$(aws appconfig list-environments --application-id "$APP_ID" --query "Items[?Name=='local'].Id | [0]")
if [ "$ENV_ID" = "None" ] || [ -z "$ENV_ID" ]; then ENV_ID=$(aws appconfig create-environment --application-id "$APP_ID" --name local --query Id); fi
PROFILE_ID=$(aws appconfig list-configuration-profiles --application-id "$APP_ID" --query "Items[?Name=='global-pool-config'].Id | [0]")
if [ "$PROFILE_ID" = "None" ] || [ -z "$PROFILE_ID" ]; then
  PROFILE_ID=$(aws appconfig create-configuration-profile --application-id "$APP_ID" --name global-pool-config --location-uri hosted --query Id)
fi
printf '{"supportedInternalCognitoPoolIds":["%s"],"supportedCustomerCognitoPoolIds":["%s"],"supportedQLSCognitoPoolIds":[]}' \
  "$POOL_ID" "$CUSTOMER_POOL" > "$HERE/global-pool-config.json"
VERSION=$(aws appconfig create-hosted-configuration-version --application-id "$APP_ID" --configuration-profile-id "$PROFILE_ID" \
  --content-type application/json --content "fileb://$HERE/global-pool-config.json" "$HERE/.appconfig-version.out" --query VersionNumber)
aws appconfig start-deployment --application-id "$APP_ID" --environment-id "$ENV_ID" --configuration-profile-id "$PROFILE_ID" \
  --configuration-version "$VERSION" --deployment-strategy-id AppConfig.AllAtOnce --query State
cat "$HERE/global-pool-config.json"; echo

if [ -n "$TEST_USER" ]; then
  step "Quince roles $TEST_ROLE_IDS for $TEST_USER"
  aws cognito-idp admin-update-user-attributes --user-pool-id "$POOL_ID" --username "$TEST_USER" \
    --user-attributes Name=custom:role_ids,Value="$TEST_ROLE_IDS"
fi

step "Writing $HERE/quince-local.env"
umask 077
cat > "$HERE/quince-local.env" <<ENV
# Local quince-mode settings for the WMS backend. Contains secrets: never commit or share.
export SPRING_PROFILES_ACTIVE=dev
export AWS_REGION=$REGION
${AWS_PROFILE:+export AWS_PROFILE=$AWS_PROFILE}
export AUTH_APPCONFIG_APPLICATION=$PREFIX-auth-manager
export AUTH_APPCONFIG_ENVIRONMENT=local
export AUTH_APPCONFIG_REGION=$REGION
export AUTH_DYNAMODB_REGION=$REGION
export AUTH_APP_CLIENT_ID=$CLIENT_ID
export AUTH_APP_CLIENT_SECRET=$CLIENT_SECRET
export AUTH_APP_USERNAME=$SERVICE_USER
export AUTH_APP_USER_ID=$SERVICE_SUB
export AUTH_APP_PASSWORD=$SERVICE_PASSWORD
export AUTHORIZATION_SERVICE_BASE_URL=http://localhost:8095
export QUINCE_USER_ACCESS_BASE_URL=http://localhost:8095
export RBAC_SHADOW_MODE=true
ENV
echo "Done. Next: attach the Lambda trigger (see NOTE above), put a real warehouse id in mock-roles.json, then"
echo "  python3 mock-authorization-service.py      # terminal 1"
echo "  source quince-local.env && <start the backend as usual>   # terminal 2"
