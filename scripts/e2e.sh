#!/usr/bin/env bash
#
# 构建内嵌前端 → 启动后端 → 跑 Playwright 冒烟（setup/login、仪表盘、OpenAPI、安全头）。
#
# 依赖：Go、Node 22+、`cd web && npm ci`、Chromium（`npx playwright install chromium`），
# 以及一个可用的 PostgreSQL。DSN 默认指向本机 nemesis_e2e 库（后端会自动建库）。
#
#   NEMESIS_PG_DSN=... NEMESIS_E2E_PORT=8787 scripts/e2e.sh
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export NEMESIS_PG_DSN="${NEMESIS_PG_DSN:-postgres://nemesis:nemesis@127.0.0.1:5432/nemesis_e2e?sslmode=disable}"
DATA="${NEMESIS_E2E_DATA:-$ROOT/data-e2e}"
PORT="${NEMESIS_E2E_PORT:-8787}"
BASE="http://127.0.0.1:$PORT"

echo "── 构建前端"
(cd web && npm run build:static)
rm -rf server/webui/dist
mkdir -p server/webui/dist
cp -r web/out/. server/webui/dist/

echo "── 构建后端（-tags embedui）"
go build -tags embedui -o nemesis ./cmd/nemesis

echo "── 启动后端 $BASE"
./nemesis -addr "127.0.0.1:$PORT" -proxy "" -data "$DATA" > /tmp/nemesis-e2e.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT

for _ in $(seq 1 60); do
  if curl -fsS "$BASE/api/health" >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! curl -fsS "$BASE/api/health" >/dev/null 2>&1; then
  echo "后端未就绪，日志尾部："
  tail -100 /tmp/nemesis-e2e.log || true
  exit 1
fi

echo "── Playwright"
(cd web && NEMESIS_E2E_BASE_URL="$BASE" npx playwright test)
