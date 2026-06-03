#!/bin/bash
# =============================================================================
# SOC endpoint entrypoint.
#
# Prepares the attack-surface services (SSH, auditd, Apache), enrolls the
# Wazuh agent against the manager using the container hostname as the agent
# name, starts the agent, and tails its log to keep the container alive.
# =============================================================================
set -u

AGENT_NAME="$(hostname)"
MANAGER="wazuh.manager"

echo "[entrypoint] Bootstrapping endpoint '${AGENT_NAME}' (manager=${MANAGER})"

# Make sure every log file the agent monitors exists up front, so the agent
# does not spam "file not found" until the services create them.
mkdir -p /var/log/audit /var/log/apache2 /run/sshd
touch /var/log/auth.log /var/log/syslog /var/log/audit/audit.log
# rsyslog drops privileges to the 'syslog' user ($PrivDropToUser syslog). If we
# leave these files owned by root (from the touch above), rsyslog cannot write
# them and auth.log/syslog stay silently empty — which breaks every auth.log
# based rule (SSH brute force, sudo/privilege escalation, suspicious process).
chown syslog:adm /var/log/auth.log /var/log/syslog 2>/dev/null || true

# Start system logging FIRST so sshd/sudo/useradd events are captured into
# /var/log/auth.log and /var/log/syslog (the sources the SOC rules read).
service rsyslog start 2>/dev/null || rsyslogd 2>/dev/null || true

# Make this box a usable brute-force target: permit root + password SSH login.
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config

# 1. Generate unique SSH host keys if not already present.
ssh-keygen -A

# 2. Start sshd.
/usr/sbin/sshd
echo "[entrypoint] sshd started."

# 3. Start auditd (best-effort — needs a privileged container for the audit
#    netlink socket; FIM still works if it cannot fully initialise).
service auditd start 2>/dev/null || auditd 2>/dev/null \
  || echo "[entrypoint] auditd could not start (continuing)."

# 4. Start apache2.
#    /etc/apache2/envvars references variables with no default, so sourcing it
#    under `set -u` aborts the whole entrypoint (a bare `|| true` cannot rescue
#    an unbound-variable error raised during a dot-source). Drop nounset for the
#    apache block only, then restore it.
set +u
. /etc/apache2/envvars 2>/dev/null || true
apache2ctl start 2>/dev/null || service apache2 start 2>/dev/null || true
set -u
echo "[entrypoint] apache2 started."

# 5. Set the root password for the brute-force simulation.
echo "root:toor" | chpasswd
echo "[entrypoint] root password set to 'toor'."

# 6. Register the agent with the manager (retry until authd is reachable).
echo "[entrypoint] Enrolling agent '${AGENT_NAME}' with ${MANAGER}:1515 ..."
until /var/ossec/bin/agent-auth -m "${MANAGER}" -A "${AGENT_NAME}"; do
  echo "[entrypoint] agent-auth failed (manager not ready?) — retrying in 5s."
  sleep 5
done
echo "[entrypoint] Agent enrolled."

# 7. Start the Wazuh agent.
/var/ossec/bin/wazuh-control start
echo "[entrypoint] wazuh-agent started."

# 8. Tail the agent log to keep the container running in the foreground.
echo "[entrypoint] Endpoint ready — tailing /var/ossec/logs/ossec.log"
exec tail -f /var/ossec/logs/ossec.log
