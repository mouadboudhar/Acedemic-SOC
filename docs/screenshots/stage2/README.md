# Stage 2 — Deliverables (Screenshots)

Evidence that both monitored endpoints are enrolled, Active, and shipping logs
that trigger built-in Wazuh rules.

Capture each screenshot into this directory with the suggested filename.

| # | Filename                  | What it must show                                                                 |
|---|---------------------------|-----------------------------------------------------------------------------------|
| 1 | `01-agents-active.png`    | Wazuh Dashboard → **Agents**: both `linux-agent-1` and `linux-agent-2` as **Active** |
| 2 | `02-rule-5710-ssh.png`    | Security Events filtered to **rule.id: 5710** — SSH failed login (non-existent user) |
| 3 | `03-rule-5402-sudo.png`   | Security Events filtered to **rule.id: 5402** — successful sudo to ROOT             |
| 4 | `04-rule-5902-useradd.png`| Security Events filtered to **rule.id: 5902** — new user added to the system        |

## How to reproduce

```bash
# 1. Build + start the agents (run from infrastructure/)
docker compose build linux-agent-1 linux-agent-2
docker compose up -d linux-agent-1 linux-agent-2

# 2. Watch enrollment happen live
docker compose logs -f linux-agent-1 linux-agent-2     # look for "Agent enrolled"

# 3. Verify both agents are Active via the REST API
python3 agents/verify_agents.py        # exits 0 when >= 2 endpoints are Active

# 4. Trigger the three built-in rules, then screenshot the dashboard
bash agents/test_builtin_rules.sh
```

Dashboard: <https://localhost:443> → **Agents** for screenshot 1, then
**Threat Hunting / Security Events** (filter `rule.id`) for screenshots 2–4.

## Stage 2 checklist

- [ ] `linux-agent-1` built and enrolled (host SSH port 2221)
- [ ] `linux-agent-2` built and enrolled (host SSH port 2222)
- [ ] Both agents report **Active** in the dashboard and in `verify_agents.py`
- [ ] Screenshot 1 — both agents Active
- [ ] Screenshot 2 — rule 5710 (SSH failed login)
- [ ] Screenshot 3 — rule 5402 (sudo execution)
- [ ] Screenshot 4 — rule 5902 (new user creation)
