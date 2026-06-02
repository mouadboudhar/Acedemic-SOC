#!/usr/bin/env bash
# =============================================================================
# Stage 2 — Trigger 3 built-in Wazuh rules to prove log ingestion works.
#
#   Test 1: SSH failed login        -> rule 5710 (login as non-existent user)
#   Test 2: sudo execution          -> rule 5402 (successful sudo to ROOT)
#   Test 3: new user creation       -> rule 5902 (new user added to the system)
#
# All three depend on the agent shipping /var/log/auth.log to the manager.
# Run AFTER `docker compose up -d` once both agents show Active.
# =============================================================================
set -u

TARGET_HOST="localhost"
TARGET_PORT="2221"          # linux-agent-1
TARGET_CONTAINER="linux-agent-1"

echo "=================================================================="
echo " Wazuh built-in rule trigger test  (target: ${TARGET_CONTAINER})"
echo "=================================================================="

# -----------------------------------------------------------------------------
# Test 1 — SSH failed login (rule 5710)
# -----------------------------------------------------------------------------
echo
echo "[Test 1] 3x failed SSH login as a non-existent user on port ${TARGET_PORT}..."
if command -v sshpass >/dev/null 2>&1; then
  for attempt in 1 2 3; do
    sshpass -p "wrongpassword" \
      ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o PreferredAuthentications=password \
          wronguser@"${TARGET_HOST}" -p "${TARGET_PORT}" true 2>/dev/null
    echo "   attempt ${attempt} done"
  done
else
  echo "   sshpass not installed — falling back to plain ssh (will still log a"
  echo "   failed auth). Install with: sudo apt-get install -y sshpass"
  for attempt in 1 2 3; do
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes \
        wronguser@"${TARGET_HOST}" -p "${TARGET_PORT}" true 2>/dev/null
    echo "   attempt ${attempt} done"
  done
fi
echo "Test 1 triggered — check Wazuh Dashboard for rule 5710"
sleep 5

# -----------------------------------------------------------------------------
# Test 2 — sudo execution (rule 5402)
# -----------------------------------------------------------------------------
echo
echo "[Test 2] sudo execution inside ${TARGET_CONTAINER}..."
docker exec "${TARGET_CONTAINER}" sudo ls /root >/dev/null 2>&1 \
  || echo "   (sudo command returned non-zero — the auth event is still logged)"
echo "Test 2 triggered — check Wazuh Dashboard for rule 5402"
sleep 5

# -----------------------------------------------------------------------------
# Test 3 — New user creation (rule 5902)
# -----------------------------------------------------------------------------
echo
echo "[Test 3] useradd inside ${TARGET_CONTAINER}..."
docker exec "${TARGET_CONTAINER}" useradd "testuser-soc-$(date +%s)" 2>/dev/null \
  || echo "   (useradd returned non-zero — the event is still logged)"
echo "Test 3 triggered — check Wazuh Dashboard for rule 5902"

echo
echo "=================================================================="
echo " Done. Allow ~30s, then check Security Events in the Wazuh"
echo " Dashboard (filter rule.id: 5710, 5402, 5902)."
echo "=================================================================="
