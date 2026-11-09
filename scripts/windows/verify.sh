#!/usr/bin/env bash
# End-to-end check for the external Windows CDB adapter: pull a PE from the
# Windows host, run cdb_observe.ps1 through remote_observe.sh, print the payload.
#
# Environment:
#   NEMESIS_WIN_HOST   user@windows-host (required, OpenSSH; alias ok)
#   NEMESIS_WIN_PS1    path to cdb_observe.ps1 on Windows (default C:/nemesis/…)
#
# The sample is pulled from the guest, so no local PE is required.
set -euo pipefail

HOST="${NEMESIS_WIN_HOST:?set NEMESIS_WIN_HOST=user@windows-host}"
DIR="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d -t nemesis-win-verify.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

echo "== host: $HOST"
ssh -o BatchMode=yes "$HOST" 'hostname && ver'

echo "== pull notepad.exe from guest"
scp -q "$HOST:C:/Windows/System32/notepad.exe" "$TMP/notepad.exe"
ls -lh "$TMP/notepad.exe"
SHA="$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP/notepad.exe")"

cat > "$TMP/request.json" <<EOF
{
  "artifact_path": "$TMP/notepad.exe",
  "artifact_sha256": "$SHA",
  "arguments": [],
  "environment": {},
  "breakpoints": ["ntdll!RtlUserThreadStart"],
  "duration_ms": 20000,
  "max_events": 5,
  "working_directory": "C:/Windows/Temp"
}
EOF

echo "== run adapter"
"$DIR/remote_observe.sh" "$TMP/request.json" | tee "$TMP/observe.json"

echo "== summary"
python3 - "$TMP/observe.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
print("debugger:", p.get("debugger"))
print("outcome :", (p.get("process") or {}).get("outcome"))
events = p.get("events") or []
print("events  :", len(events))
for e in events[:5]:
    print("  ", e.get("symbol"), e.get("load_address"),
          "registers=%d" % len(e.get("registers") or []))
PY
