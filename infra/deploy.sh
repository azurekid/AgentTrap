#!/usr/bin/env bash
# Provision AgentLens on Azure (Bicep) and deploy the application code (infra/deploy-code.sh).
#
#   infra/deploy.sh                 # provision + deploy
#   infra/deploy.sh --what-if       # preview infrastructure changes only
#   infra/deploy.sh --code-only     # redeploy code to existing resources
#
# Environment: RESOURCE_GROUP (default rg-agentlens), LOCATION (default westeurope),
#              AZURE_SUBSCRIPTION_ID (default: current az account),
#              URLHAUS_AUTH_KEY (optional abuse.ch key; a provisioning run without it turns lookups off).
set -euo pipefail

cd "$(dirname "$0")/.."
RESOURCE_GROUP="${RESOURCE_GROUP:-rg-agentlens}"
LOCATION="${LOCATION:-westeurope}"
MODE="${1:-deploy}"
TEMPLATE=infra/main.bicep
PARAMETERS=infra/main.parameters.json
# Secure parameter passed through a temporary file, not the command line (visible in process lists).
SECRET_PARAMS="$(mktemp)"
trap 'rm -f "$SECRET_PARAMS"' EXIT
python3 -c 'import json, os, sys; json.dump({"urlhausAuthKey": {"value": os.environ.get("URLHAUS_AUTH_KEY", "")}}, sys.stdout)' > "$SECRET_PARAMS"

az account show --output none 2>/dev/null || { echo "Run 'az login' first." >&2; exit 1; }
if [ -n "${AZURE_SUBSCRIPTION_ID:-}" ]; then
  az account set --subscription "$AZURE_SUBSCRIPTION_ID"
fi
echo "Subscription: $(az account show --query name -o tsv)"
echo "Resource group: $RESOURCE_GROUP ($LOCATION)"

case "$MODE" in
  --what-if)
    az group create --name "$RESOURCE_GROUP" --location "$LOCATION" --tags application=agentlens --output none
    az deployment group what-if --resource-group "$RESOURCE_GROUP" \
      --template-file "$TEMPLATE" --parameters "@$PARAMETERS" --parameters "@$SECRET_PARAMS" \
      --parameters location="$LOCATION"
    exit 0
    ;;
  --code-only)
    APP_NAME="${APP_NAME:-$(az webapp list --resource-group "$RESOURCE_GROUP" --query "[?tags.application=='agentlens'].name | [0]" -o tsv)}"
    [ -n "$APP_NAME" ] || { echo "No AgentLens web app in $RESOURCE_GROUP. Set APP_NAME to deploy to an existing legacy app." >&2; exit 1; }
    ;;
  deploy)
    az group create --name "$RESOURCE_GROUP" --location "$LOCATION" --tags application=agentlens --output none
    DEPLOYMENT="agentlens-$(date -u +%Y%m%d%H%M%S)"
    az deployment group create --resource-group "$RESOURCE_GROUP" --name "$DEPLOYMENT" \
      --template-file "$TEMPLATE" --parameters "@$PARAMETERS" --parameters "@$SECRET_PARAMS" \
      --parameters location="$LOCATION" --output none
    APP_NAME="$(az deployment group show -g "$RESOURCE_GROUP" -n "$DEPLOYMENT" --query properties.outputs.webAppName.value -o tsv)"
    ;;
  *)
    echo "Unknown option: $MODE" >&2; exit 2
    ;;
esac

infra/package.sh dist/agentlens.zip
infra/deploy-code.sh "$RESOURCE_GROUP" "$APP_NAME" dist/agentlens.zip
