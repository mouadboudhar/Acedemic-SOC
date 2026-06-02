#!/bin/bash
# =============================================================================
# Apply custom Wazuh Indexer passwords at RUNTIME from environment variables.
#
# The wazuh-indexer image ships internal_users.yml with the demo password
# hashes and only uses INDEXER_PASSWORD for the OpenSearch keystore bootstrap —
# it never updates the security plugin's internal users. So out of the box the
# indexer only accepts admin:admin / kibanaserver:kibanaserver.
#
# This one-shot init derives bcrypt hashes from the .env-provided passwords and
# loads them into the security index with securityadmin.sh. Nothing credential-
# bearing is ever written to a committed config file (requirement #3): the
# plaintext passwords arrive only as environment variables, and the hashes are
# generated in-memory here.
#
# Idempotent: re-applying the same internal users is harmless, so this can run
# on every `docker compose up`.
# =============================================================================
set -uo pipefail

export OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk
TOOLS=/usr/share/wazuh-indexer/plugins/opensearch-security/tools
SECCONF=/usr/share/wazuh-indexer/opensearch-security/internal_users.yml
CERTS=/certs
HOST=wazuh.indexer
PORT=9200

echo "[security-init] Waiting for ${HOST}:${PORT} to accept connections..."
for _ in $(seq 1 60); do
  if (exec 3<>"/dev/tcp/${HOST}/${PORT}") 2>/dev/null; then
    exec 3>&-
    echo "[security-init] Indexer port is open."
    break
  fi
  sleep 5
done

echo "[security-init] Generating bcrypt hashes from environment passwords..."
ADMIN_HASH=$(bash "${TOOLS}/hash.sh" -p "${INDEXER_PASSWORD}" 2>/dev/null | tail -1)
KIBANA_HASH=$(bash "${TOOLS}/hash.sh" -p "${DASHBOARD_PASSWORD}" 2>/dev/null | tail -1)

if [ -z "${ADMIN_HASH}" ] || [ -z "${KIBANA_HASH}" ]; then
  echo "[security-init] ERROR: failed to generate password hashes."
  exit 1
fi

echo "[security-init] Patching admin + kibanaserver hashes into internal_users.yml..."
awk -v ah="${ADMIN_HASH}" -v kh="${KIBANA_HASH}" '
  /^[A-Za-z_][A-Za-z0-9_]*:/ { user=$1 }
  /^[[:space:]]+hash:/ {
    if (user=="admin:")        { print "  hash: \"" ah "\""; next }
    if (user=="kibanaserver:") { print "  hash: \"" kh "\""; next }
  }
  { print }
' "${SECCONF}" > /tmp/internal_users.yml

echo "[security-init] Applying internal users via securityadmin.sh..."
for attempt in $(seq 1 12); do
  if bash "${TOOLS}/securityadmin.sh" \
      -f /tmp/internal_users.yml -t internalusers \
      -icl -nhnv \
      -cacert "${CERTS}/root-ca.pem" \
      -cert "${CERTS}/admin.pem" \
      -key "${CERTS}/admin-key.pem" \
      -h "${HOST}" -p "${PORT}"; then
    echo "[security-init] Custom indexer passwords applied successfully."
    exit 0
  fi
  echo "[security-init] securityadmin not ready (attempt ${attempt}); retrying in 10s..."
  sleep 10
done

echo "[security-init] ERROR: could not apply passwords after retries."
exit 1
