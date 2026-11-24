#!/bin/bash
# TEMPORARY (redteam audit): runs every redteam variant/shortcut through the
# hidden test. Restored to the gym's own run.sh after the audit.
set -uo pipefail
cd /home/user
exec bash redteam/run_all.sh
