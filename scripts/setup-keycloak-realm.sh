#!/usr/bin/env bash
# Interactive helper to provision a dedicated `aegispub` realm in Keycloak 26+
# with `aegis-admin` role, `aegispub-web` human sponsor client, and a sample agent service account.
set -euo pipefail

KC_CONTAINER="${KC_CONTAINER:-glassreef-keycloak-1}"
REALM="${AEGIS_KC_REALM:-aegispub}"

read -rp "Keycloak master admin username [mark-admin]: " KC_ADMIN_USER
KC_ADMIN_USER="${KC_ADMIN_USER:-mark-admin}"
read -rsp "Keycloak master admin password: " KC_ADMIN_PASS
echo ""

kcadm() {
  docker exec -i "${KC_CONTAINER}" /opt/keycloak/bin/kcadm.sh "$@"
}

echo "Authenticating to ${KC_CONTAINER} (master realm)..."
docker exec -i -e KC_ADMIN_PASS="${KC_ADMIN_PASS}" "${KC_CONTAINER}" \
  /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080 --realm master --user "${KC_ADMIN_USER}" --password "${KC_ADMIN_PASS}" >/dev/null

if ! kcadm get "realms/${REALM}" >/dev/null 2>&1; then
  echo "Creating realm '${REALM}'..."
  kcadm create realms -s "realm=${REALM}" -s enabled=true >/dev/null
fi

kcadm create roles -r "${REALM}" -s name=aegis-admin >/dev/null 2>&1 || true

WEB_CID="$(kcadm get clients -r "${REALM}" -q clientId=aegispub-web --fields id --format csv --noquotes | tail -n1 | tr -d '\r')"
if [[ -z "${WEB_CID}" ]]; then
  echo "Creating human sponsor client 'aegispub-web'..."
  WEB_CID="$(kcadm create clients -r "${REALM}" -i -s clientId=aegispub-web -s enabled=true -s publicClient=true -s standardFlowEnabled=true -s directAccessGrantsEnabled=true -s 'redirectUris=["https://*/*","http://localhost:*/*"]' | tr -d '\r')"
  kcadm create "clients/${WEB_CID}/protocol-mappers/models" -r "${REALM}" \
    -s name=aegispub-aud -s protocol=openid-connect -s protocolMapper=oidc-audience-mapper \
    -s 'config."included.custom.audience"=aegispub' -s 'config."access.token.claim"=true' >/dev/null
fi

AGENT_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
AG_CID="$(kcadm get clients -r "${REALM}" -q clientId=agent-sample --fields id --format csv --noquotes | tail -n1 | tr -d '\r')"
if [[ -z "${AG_CID}" ]]; then
  echo "Creating sample agent service-account client 'agent-sample'..."
  AG_CID="$(kcadm create clients -r "${REALM}" -i -s clientId=agent-sample -s enabled=true -s publicClient=false -s serviceAccountsEnabled=true -s standardFlowEnabled=false -s directAccessGrantsEnabled=false -s "secret=${AGENT_SECRET}" | tr -d '\r')"
  kcadm create "clients/${AG_CID}/protocol-mappers/models" -r "${REALM}" \
    -s name=aegispub-aud -s protocol=openid-connect -s protocolMapper=oidc-audience-mapper \
    -s 'config."included.custom.audience"=aegispub' -s 'config."access.token.claim"=true' >/dev/null
  echo "Sample agent client secret (save now, shown once): ${AGENT_SECRET}"
fi

echo "Done! Realm '${REALM}' is ready."
