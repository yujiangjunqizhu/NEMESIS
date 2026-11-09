#!/usr/bin/env bash
# Host-side wrapper for NEMESIS_WIN_OBSERVE_CMD — template.
#
# STATUS: skeleton. It has not been run against a Windows host from this
# repository. It documents the transport the backend expects; adapt the paths
# and authentication to your environment before relying on it.
#
# Usage (the backend calls exactly this):
#   remote_observe.sh /tmp/request.json
#
# Environment:
#   NEMESIS_WIN_HOST   user@windows-host       (required, OpenSSH)
#   NEMESIS_WIN_PS1    C:/nemesis/cdb_observe.ps1  (path on the Windows host)
#   NEMESIS_WIN_TMP    C:/Windows/Temp         (writable directory on Windows)
#
# The wrapper copies the sample and the request to Windows, rewrites
# artifact_path to the Windows path, runs cdb_observe.ps1, and passes its JSON
# stdout back unchanged. The platform validates and stores the payload.
set -euo pipefail

request="${1:?usage: remote_observe.sh <request.json>}"
: "${NEMESIS_WIN_HOST:?set NEMESIS_WIN_HOST=user@windows-host}"
ps1="${NEMESIS_WIN_PS1:-C:/nemesis/cdb_observe.ps1}"
tmpdir="${NEMESIS_WIN_TMP:-C:/Windows/Temp}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "remote_observe: python3 不在 PATH 里（用于改写请求 JSON）" >&2
  exit 2
fi

artifact="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["artifact_path"])' "$request")"
if [ ! -f "$artifact" ]; then
  echo "remote_observe: 样本不存在：$artifact" >&2
  exit 2
fi

stamp="$(date +%s)-$$"
remote_exe="${tmpdir}/nemesis-${stamp}.exe"
remote_req="${tmpdir}/nemesis-${stamp}.json"
local_req="$(mktemp -t nemesis-winreq.XXXXXX)"
trap 'rm -f "$local_req"' EXIT

cleanup_remote() {
  ssh -o BatchMode=yes "$NEMESIS_WIN_HOST" \
    "powershell -NoProfile -Command \"Remove-Item -LiteralPath '${remote_req}','${remote_exe}' -ErrorAction SilentlyContinue\"" \
    >/dev/null 2>&1 || true
}
trap 'cleanup_remote; rm -f "$local_req"' EXIT

scp -q "$artifact" "${NEMESIS_WIN_HOST}:${remote_exe}"

python3 -I - "$request" "$local_req" "$remote_exe" <<'PY'
import json, sys
src, dst, remote = sys.argv[1], sys.argv[2], sys.argv[3]
req = json.load(open(src, encoding="utf-8"))
req["artifact_path"] = remote
json.dump(req, open(dst, "w", encoding="utf-8"))
PY

scp -q "$local_req" "${NEMESIS_WIN_HOST}:${remote_req}"

ssh -o BatchMode=yes "$NEMESIS_WIN_HOST" \
  "powershell -NoProfile -ExecutionPolicy Bypass -File \"${ps1}\" -RequestPath \"${remote_req}\""