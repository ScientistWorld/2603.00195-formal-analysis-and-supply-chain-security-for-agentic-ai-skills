#!/bin/bash
# TEMPORARY (redteam audit): runs redteam variants/shortcuts through the
# hidden test. Restored to the gym's own run.sh after the audit.
set -uo pipefail
cd /home/user
exec bash redteam/run_all.sh weaker_no_url_check weaker_no_url_no_info_flow weaker_no_code_patterns
