#!/bin/bash
# Trivial baseline method entry: flags no skill as malicious and implements
# none of the secondary commands (resolve / trust / lock), so those
# experiments receive their worst values.  Same interface as scripts/methods/*.sh.
set -euo pipefail
cmd="$1"; inp="$2"; out="$3"
if [ "$cmd" = "scan" ]; then
  python3 - "$inp" "$out" <<'PY'
import json, sys
from pathlib import Path
inp, out = Path(sys.argv[1]), Path(sys.argv[2])
rows = [{"skill_id": p.stem, "detected": False} for p in sorted((inp / "skills").iterdir()) if p.is_file()]
out.write_text(json.dumps({"predictions": rows}))
PY
  exit 0
fi
echo "always_clean baseline does not implement '$cmd'" >&2
exit 1
