#!/bin/sh
# Record one labeled lab session.  Usage: ./lab-run.sh ID KIND GROUP LISTEN_ADDRESS [NOTE]
# Example: ./lab-run.sh artex-01 artex attack 10.99.0.30     GROUP is attack, harmless or gray
set -eu
[ $# -eq 4 ] || [ $# -eq 5 ] || { sed -n 2,3p "$0"; exit 1; }
case "$1$2" in *[!A-Za-z0-9_-]*) echo "ID and KIND: letters, digits, - and _ only"; exit 1;; esac
case "$3" in attack|harmless|gray) ;; *) echo "GROUP must be attack, harmless or gray"; exit 1;; esac
cd "$(dirname "$0")"; mkdir -p data/lab
[ ! -e "data/lab/$1.jsonl" ] || { echo "$1 is already recorded; pick a new ID"; exit 1; }
python3 honeypot.py --bind "$4" --port 8099 --log "data/lab/$1.jsonl" --secret-file "data/$1.secret" &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
sleep 1; kill -0 $pid
echo "Run the visitor against http://$4:8099/ now. Press Enter here when it has finished."
read -r _
python3 - "$1" "$2" "$3" "${5:-}" <<'PY'
import json, sys
from pathlib import Path
p = Path("data/lab/plan.json")
rows = json.loads(p.read_text()) if p.exists() else []
rows.append(dict(zip(("id", "kind", "group", "note"), sys.argv[1:5])))
p.write_text(json.dumps(rows, indent=1))
PY
echo "Saved. Score everything so far with: python3 score.py data/lab"
