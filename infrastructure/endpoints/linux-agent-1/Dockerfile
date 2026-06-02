# =============================================================================
# Monitored SOC endpoint — Ubuntu 22.04 host running a Wazuh 4.7.4 agent.
#
# This image is intentionally "soft": it exposes SSH, Apache and common
# recon tooling so later stages (Stage 7) can simulate brute-force, web
# error floods, suspicious processes and privilege escalation against it.
# The Wazuh agent ships its logs to the manager at hostname `wazuh.manager`.
# =============================================================================
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV WAZUH_MANAGER=wazuh.manager

# --- Base tooling + Stage 7 attack-surface packages --------------------------
# rsyslog is required so sshd/sudo/useradd events land in /var/log/auth.log
# and /var/log/syslog (the files the Wazuh agent is configured to monitor).
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget gnupg2 lsb-release \
        sudo net-tools \
        rsyslog \
        openssh-server \
        nmap netcat-traditional \
        apache2 \
        auditd audispd-plugins \
        python3 python3-pip \
    && rm -rf /var/lib/apt/lists/*

# --- Install Wazuh agent 4.7.4 from the official apt repository ---------------
RUN curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import \
    && chmod 644 /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && apt-get install -y wazuh-agent=4.7.4-1 \
    && rm -rf /var/lib/apt/lists/* \
    # Pin the agent: disable the repo so apt can never silently upgrade it.
    && sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list

# --- Agent configuration (manager address, log sources, FIM) -----------------
COPY ossec.conf /var/ossec/etc/ossec.conf
RUN chown root:wazuh /var/ossec/etc/ossec.conf && chmod 660 /var/ossec/etc/ossec.conf

# --- Startup orchestration ---------------------------------------------------
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# SSH (brute-force target in Stage 7)
EXPOSE 22

ENTRYPOINT ["/entrypoint.sh"]
