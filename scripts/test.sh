#!/usr/bin/env bash
#
# 跑全部 Go 测试。默认**每个测试包一个独立的空库**，与 CI 完全一致。
#
# 为什么不能直接 `go test ./...`：这些测试打的是真实 PostgreSQL，包与包之间会互相污染
# ——同一个库里残留的任务/公司/资产会让别的包的断言失败。实测：共用一库时全量跑是红的、
# 单包跑是绿的。而 `go test ./...` 默认还会**并行**跑不同包，争用更凶。串行 -p 1 也不够
# （CI 的注释里记着：那只是把失败收敛到 server 包）。
#
# 用法：
#   scripts/test.sh              # 全部包，每包一库
#   scripts/test.sh ./server/    # 只跑指定包（同样给它单独的库）
#
# 环境：
#   NEMESIS_PG_HOST/PORT/USER/PASSWORD  连接参数；默认 127.0.0.1:5432 / nemesis / nemesis
#   NEMESIS_PG_CONTAINER                宿主机没有 psql 时，改用这个容器里的 psql
#                                       （开发环境 PG 通常跑在 Docker 里；默认 nemesis-pg）
#   NEMESIS_TEST_KEEP_DB=1              跑完保留测试库，便于事后翻数据
#
# 固定带 -count=1：Go 会缓存测试结果，而缓存键里**不含数据库内容**——同一个 DSN 上一轮
# 的 ok 会被直接复用，哪怕这轮库里已经不一样了。要的是"现在这次真的跑了"。

set -euo pipefail

PGHOST="${NEMESIS_PG_HOST:-127.0.0.1}"
PGPORT="${NEMESIS_PG_PORT:-5432}"
PGUSER="${NEMESIS_PG_USER:-nemesis}"
export PGPASSWORD="${NEMESIS_PG_PASSWORD:-nemesis}"
PG_CONTAINER="${NEMESIS_PG_CONTAINER:-nemesis-pg}"

MOD="$(go list -m)"

# 先做一次编译与 vet：它们不需要数据库，失败得快，早报早停。
echo "── build + vet"
go build ./...
go vet ./...

# psql 优先用宿主机的；没有就退回容器里的——开发环境 PG 基本都是 Docker 起的，
# 要求每个人再装一份客户端没必要。
if command -v psql >/dev/null 2>&1; then
  psql_run() { psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d postgres -q "$@"; }
  PSQL_VIA="宿主机 psql"
elif docker inspect -f '{{.State.Running}}' "$PG_CONTAINER" >/dev/null 2>&1; then
  psql_run() { docker exec -e PGPASSWORD="$PGPASSWORD" -i "$PG_CONTAINER" \
                 psql -U "$PGUSER" -d postgres -q "$@"; }
  PSQL_VIA="容器 $PG_CONTAINER 里的 psql"
else
  echo "没有可用的 psql：宿主机没装，容器 $PG_CONTAINER 也没在跑。" >&2
  echo "装一个 psql，或设 NEMESIS_PG_CONTAINER 指向你的 PG 容器。" >&2
  exit 1
fi
echo "── 用 $PSQL_VIA 建测试库"

# 这里**不做**连通性探测：容器内的 pg_hba 对 127.0.0.1 通常是 trust，从容器里探永远成功，
# 探不出宿主机侧凭据对不对（测试是从宿主机连的，走 scram，需要真密码）。
# 改成直接检测"因数据库不可用而跳过"——那才是假绿的真正形态，见下面 run_pkg。

targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  # 不用 mapfile：macOS 自带的是 bash 3.2，没有这个内建命令。
  targets=()
  while IFS= read -r p; do
    [ -n "$p" ] && targets+=("$p")
  done < <(go list ./...)
fi

# 把用户给的参数（完整包名 github.com/x/y/db 或目录 ./db/ 或 db）统一成 go test 认的路径。
#
# 两个坑都在这里踩过：
#   1. 一律剥模块前缀 → 传 ./db/ 时算成 "."（仓库根、没有测试文件），整个循环 continue
#      掉、最后打印"全部通过"——一次都没跑，是彻底的假绿。
#   2. 剥完前缀得到裸目录名（如 agent）后直接 `go test agent/`，Go 会把它当成**标准库
#      路径**，报 "package agent is not in std"。必须带 ./ 前缀才是相对目录。
pkg_dir() {
  case "$1" in
    ./*|../*|/*) printf '%s' "${1%/}" ;;
    *)           printf './%s' "${1#"$MOD"/}" ;;
  esac
}

failed=0
for pkg in "${targets[@]}"; do
  dir="$(pkg_dir "$pkg")"

  # 没有测试文件的包跳过——别把 [no test files] 当成一关。
  if ! ls "$dir"/*_test.go >/dev/null 2>&1; then
    echo "── $pkg  (无测试文件，跳过)"
    continue
  fi

  # 库名从目录路径派生：可重复、可预测，出问题时能直接连上去看。
  db="nemesis_test_$(printf '%s' "$dir" | tr '/.' '__')"
  psql_run -c "DROP DATABASE IF EXISTS $db" -c "CREATE DATABASE $db" >/dev/null

  echo "── $pkg  (db: $db)"
  out="$(NEMESIS_PG_DSN="postgres://$PGUSER:$PGPASSWORD@$PGHOST:$PGPORT/$db?sslmode=disable" \
         go test -count=1 "$dir/" 2>&1)" || failed=1
  printf '%s\n' "$out"

  # "跳过的包在 Go 里报 ok" —— 凭据不对时 db.Open 失败，测试走 t.Skipf("postgres
  # unavailable")，于是整包显示绿色、其实一条断言都没跑。实测踩过这个假绿，所以
  # 这里把"因为连不上数据库而跳过"当成失败。
  if printf '%s' "$out" | grep -q "postgres unavailable"; then
    echo "  ✗ 有测试因连不上数据库而跳过——这类跳过在 Go 里报 ok，是假绿。" >&2
    echo "    检查 NEMESIS_PG_PASSWORD（本仓库 docker-compose 默认 nemesisdev）。" >&2
    failed=1
  fi

  if [ "${NEMESIS_TEST_KEEP_DB:-0}" != "1" ]; then
    psql_run -c "DROP DATABASE IF EXISTS $db" >/dev/null
  fi
done

if [ "$failed" -ne 0 ]; then
  echo
  echo "有包未通过。注意：某个包失败后先看它自己的库，别急着怪别的包——每包一库就是为了"
  echo "排除这种串扰。要保留库排查：NEMESIS_TEST_KEEP_DB=1 scripts/test.sh <包>"
  exit 1
fi
echo
echo "全部通过。"