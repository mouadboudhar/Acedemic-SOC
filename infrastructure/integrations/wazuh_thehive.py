#!/usr/bin/env python3
# =============================================================================
# Wazuh -> TheHive integration — PLACEHOLDER (filled in Stage 4).
#
# Mounted into the Wazuh Manager at:
#     /var/ossec/integrations/custom-thehive
#
# Wazuh's integrator daemon calls this script with these positional args:
#     argv[1] = path to the alert file (JSON)
#     argv[2] = API key   (from the <api_key> in ossec.conf <integration>)
#     argv[3] = hook URL   (from <hook_url> in ossec.conf <integration>)
#
# Stage 4 will implement: read the alert, map it to a TheHive alert/case via
# the TheHive REST API, and POST it. For now this is an inert stub so the mount
# exists and the container does not need to be recreated when Stage 4 lands.
#
# NOTE: must stay executable. The companion `custom-thehive.py` naming and the
# ossec.conf <integration> block are added in Stage 4.
# =============================================================================
import sys


def main() -> None:
    # Placeholder: real implementation arrives in Stage 4.
    # Intentionally a no-op so test alerts do not error the integrator daemon.
    if len(sys.argv) < 2:
        return
    # alert_file = sys.argv[1]
    # api_key    = sys.argv[2] if len(sys.argv) > 2 else None
    # hook_url   = sys.argv[3] if len(sys.argv) > 3 else None
    return


if __name__ == "__main__":
    main()
