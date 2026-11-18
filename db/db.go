// Package db is the PostgreSQL data source for NEMESIS (取代旧 graph 单文件 SQLite)。
// 它打开连接、应用 schema、并 seed 内置 agent 与变量目录。
package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
	"github.com/yujiangjunqizhu/nemesis/config"
)

//go:embed schema.sql
var schemaSQL string

// schemaRevision identifies the embedded schema.sql. Startup applies the DDL only
// when this value changes instead of replaying ~1600 lines of CREATE/ALTER on
// every boot. schema.sql itself stays idempotent — first installs and the raw
// `psql < schema.sql` path still rely on that; this is only a fast path.
var schemaRevision = func() string {
	sum := sha256.Sum256([]byte(schemaSQL))
	return hex.EncodeToString(sum[:])
}()

// SchemaRevision returns the revision of the embedded schema.
func SchemaRevision() string { return schemaRevision }

// schemaVersionDDL must not depend on schema.sql: it is what records whether
// schema.sql has ever been applied.
const schemaVersionDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
    version    TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns 是连接池上限，见 Open 里的说明。取值远低于 PostgreSQL 默认的
// max_connections=100，同时远高于应用自身的嵌套取连接深度（启动期的 schema
// advisory lock 会在持有一条连接的同时让 seedBuiltins 另取连接），不会自锁。
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env NEMESIS_PG_DSN > config file (config.json). There is no
// built-in default — it errors if neither source is configured.
func DSN() (dsn, source string, err error) {
	return config.PostgresDSN()
}

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
type DB struct{ *sql.DB }

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil // unparseable DSN — let the normal Open fail with a clear error
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil // best-effort; let Open surface the real error
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		return nil
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		if _, err := admin.Exec(`CREATE DATABASE "` + dbName + `"`); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// Open connects, applies the schema (idempotent), and seeds builtin rows.
func Open(dsn string) (*DB, error) {
	// A configured-but-malformed secret key must fail loudly here rather than
	// silently degrade to plaintext storage at the first profile save.
	if err := ValidateSecretKey(); err != nil {
		return nil, fmt.Errorf("NEMESIS_SECRET_KEY: %w", err)
	}
	warnOncePlaintextSecrets()
	if err := ensureDatabase(dsn); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	// database/sql 默认不限制连接数：池里没有空闲连接时会无条件新建，一路顶到
	// PostgreSQL 的 max_connections（默认 100）才被拒，于是高峰期的查询拿到的是
	// `FATAL: sorry, too many clients already` 这种**错误**。封顶之后超额查询改为
	// 排队等待空闲连接——同样的负载下变成变慢而不是报错，调用方不必再去区分
	// "读不到"和"没有"。maxOpenConns 要留出余量给 psql / reset-password.sh 以及
	// 可能并存的其他实例；若 max_connections 调低过，这里也要跟着往下调。
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	d := &DB{sqlDB}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until both DDL and seeding
	// finish so concurrent application instances cannot initialize out of order.
	err = withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
		ctx := context.Background()
		if _, err := conn.ExecContext(ctx, schemaVersionDDL); err != nil {
			return fmt.Errorf("schema_migrations: %w", err)
		}
		var applied string
		qerr := conn.QueryRowContext(ctx,
			`SELECT version FROM schema_migrations ORDER BY applied_at DESC LIMIT 1`).Scan(&applied)
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			return fmt.Errorf("read schema version: %w", qerr)
		}
		if applied != schemaRevision {
			if err := applySchemaWithRetry(ctx, conn, time.Sleep); err != nil {
				return fmt.Errorf("apply schema: %w", err)
			}
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO schema_migrations(version) VALUES($1) ON CONFLICT (version) DO NOTHING`,
				schemaRevision); err != nil {
				return fmt.Errorf("record schema version: %w", err)
			}
			log.Printf("[pg] schema 已应用/更新: %s", shortRevision(schemaRevision))
		} else {
			log.Printf("[pg] schema 未变化（%s），跳过 DDL", shortRevision(schemaRevision))
		}
		if err := d.seedBuiltins(); err != nil {
			return fmt.Errorf("seed builtins: %w", err)
		}
		return nil
	})
	if err != nil {
		sqlDB.Close()
		return nil, err
	}
	return d, nil
}

func shortRevision(rev string) string {
	if len(rev) > 12 {
		return rev[:12]
	}
	return rev
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // 建行时的默认交互式 shell 开关；ON CONFLICT 不覆盖用户后续手动开关
	runSeconds            *int // 建行时的单次 run 墙钟上限(秒)；nil=用种子默认(1200)，0=不限时
}

type promptVar struct{ name, desc, example, source string }

// intp 返回 v 的指针，用于给 builtinAgent 可选字段(如 runSeconds)显式取值。
func intp(v int) *int { return &v }

// reaMCPUArgs is the JSONB `args` for the seeded REA MCP row: the absolute path
// of the vendored launcher plus the `mcp` subcommand that starts its stdio
// server. Absolute because the spawned process inherits a CWD that is not
// necessarily the repository root (go run, service managers, containers).
func reaMCPUArgs() string {
	p := filepath.Join(config.BaseDir(), "rea", "scripts", "rea.mjs")
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	b, err := json.Marshal([]string{p, "mcp"})
	if err != nil {
		return "[]"
	}
	return string(b)
}

// builtinAgents mirrors docs §5(a). 内置工具不入库；这里只 seed agent + 变量目录。
// 注：planner/worker/mainagent/auto 的交互式 shell 默认由下方 interactive_shell_default_v1
// 块统一置 true（尊重后续 toggle）；这里的 interactiveShell 只给需要「建行即默认开」的新 agent。
var builtinAgents = []builtinAgent{
	{"goals", "目标拆解", "goals", "把漏洞挖掘任务目标拆解成若干独立、可验证的子目标。", []promptVar{
		{"EngagementDescription", "任务描述（测试对象/背景）", "测试 example.com 站点", "exploration"},
		// Now 是全局 runtime 变量(见 server.globalPromptVars),不再在各 agent 目录里
		// 重复定义,否则 withGlobalVars 追加时会与全局项撞名。
	}, false, nil},
	{"planner", "规划", "planner", "读取态势、判定目标，只在确有未覆盖的新方向时补充探索意图（每任务一个规划循环）。", []promptVar{
		{"Goal", "任务总目标", "拿下 example.com 的管理员权限", "exploration"},
		{"AssetSummary", "资产计数/类型分布摘要(可选)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "主", "main", "人机接口：观察进展，把人的意图落成 hint 或高优先级意图。", []promptVar{
		{"Goal", "当前任务目标", "拿下 example.com 的管理员权限", "exploration"},
		{"AssetSummary", "开局态势摘要(可选)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "已确认漏洞摘要(可选)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "执行", "worker", "领取一条意图执行，把发现的事实/漏洞写回知识图谱后停止。", []promptVar{
		{"ProxyAddr", "记录代理地址(驱动 if 双文案)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "worker 自我标识(可选)", "worker-1", "runtime"},
	}, false, nil},
	// Auto:内置「平台操作」agent。不参与渗透编排循环,经对话页驱动,用工具操作平台。
	{"auto", "Auto", "assistant", "平台操作助手：用工具管理任务(建/看/暂停/给提示)与资产，并可创建/修改 skill、自定义工具、MCP。", nil, false, nil},
	// 渗透测试:内置「独立渗透」agent。经对话页驱动,一人从侦察到收尾走完整条渗透链,自己规划自己执行自己验证。默认开启交互式 shell。
	{"pentest", "渗透利用", "assistant", "独立渗透利用 agent（线上目标线）：一人从侦察→找攻击面→深入利用→验证→收尾走完整条链，自己规划、自己执行、自己对抗式验证。", nil, true, intp(0)},
	// 逆向漏洞挖掘:内置「独立逆向」agent。经对话页驱动,面向交付产物(二进制/安装包/
	// 固件/脚本/浏览器应用)做逆向分析,定位攻击面、(授权且运行环境具备时)动态验证、
	// 回写发现。逆向能力来自内置的 rea MCP（通过 MCP 可见性直接授予，技能只作说明）。
	{"reverse", "逆向漏洞挖掘", "assistant", "独立逆向漏洞挖掘 agent（交付产物线）：面向二进制/安装包/固件/脚本做逆向分析，从静态与运行期证据定位攻击面、验证可利用性，并把可复现的发现写回知识图谱。", nil, true, intp(0)},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// 'Now' 从各 agent 目录提升为全局 runtime 变量后,旧库里 goals 仍残留一条 'Now'
	// 会与全局项撞名(前端变量列表 key 重复);一并清掉。
	if _, err := d.Exec(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the runtime agents (planner/worker/mainagent/auto)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) stays off. Runs after the column exists (schema applied before seed).
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v1", "true")
	}
	// Seed the built-in browser (Playwright) MCP once — DISABLED by default (用户
	// 需要时自行启用), no proxy by default. The traffic-capture toggle injects/strips
	// the recording proxy + CA at runtime (server.Manager.syncBrowserMCPProxy).
	// Insert only if absent so we never clobber user edits (args/env/enabled/
	// visibility) on restart.
	if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', 'npx', $1, '{}', false)
ON CONFLICT (name) DO NOTHING`,
		`["@playwright/mcp","--headless"]`); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	// Seed the built-in REA (reverse-engineering) MCP once. REA ships vendored
	// under <BaseDir>/rea and is launched from source with the system `node` — no
	// npx, no registry fetch. Enabled by default so the capability is live on a
	// fresh install; its ~100 tools stay locked until an agent invokes the
	// reverse-engineer-anything skill (frontmatter `mcps: rea`), which is what
	// reveals and unlocks them. Insert only if absent so we never clobber user
	// edits (args/env/enabled/visibility) on restart.
	if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('rea', 'stdio', 'node', $1, '{}', true)
ON CONFLICT (name) DO NOTHING`, reaMCPUArgs()); err != nil {
		return fmt.Errorf("seed rea mcp: %w", err)
	}
	// NOTE: the placeholder ScopeSentry data-source MCP (empty URL + empty X-API-Key,
	// disabled) is seeded directly in schema.sql §F so a raw `psql < schema.sql` init
	// also gets it. schema.sql is Exec'd on every startup, so it stays idempotent.
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedBuiltinMCPVisibility(); err != nil {
		return fmt.Errorf("seed mcp visibility: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedREInterceptRules(); err != nil {
		return fmt.Errorf("seed RE intercept rules: %w", err)
	}
	if err := d.seedREInterceptRulesV2(); err != nil {
		return fmt.Errorf("widen RE intercept rules: %w", err)
	}
	// v3 补上"包装调用"那一半：技能门控下智能体经 ExecuteExtraTool 调 REA 工具，
	// v1/v2 的 tool_name 规则看不到真实工具名（见 seedREInterceptRulesV3）。
	if err := d.seedREInterceptRulesV3(); err != nil {
		return fmt.Errorf("gate wrapped RE calls: %w", err)
	}
	// v4 扩执行族：REA 6.9.0 的构建机动作与停止抓取在旧 body 之外。
	if err := d.seedREInterceptRulesV4(); err != nil {
		return fmt.Errorf("widen RE execution family: %w", err)
	}
	// 规则写对还不够：guard 另有一层「哪些工具进闸门系统」的白名单，REA 整族从来
	// 不在里面，导致上面的规则一次都没被查询过。
	if err := d.seedInterceptEnabledToolsREA(); err != nil {
		return fmt.Errorf("admit REA tools to intercept: %w", err)
	}
	if err := d.seedBuiltinTaskTemplates(); err != nil {
		return fmt.Errorf("seed builtin task templates: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	return nil
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[内置] 政府网站 (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[内置] 政府网站 (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[内置] 教育网站 (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[内置] 教育网站 (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a shipped skill's directory name → the built-in
// agent keys that should see it by default. The skill FILES themselves live on the
// filesystem (SkillDir, loaded by norma at runtime); DB only carries this visibility
// binding. Skills omitted here (e.g. playwright-cli, scopesentry) ship invisible by
// default — the user turns them on per-agent when needed. scopesentry additionally
// declares `mcps: ScopeSentry`, which only takes effect once it's made visible and
// that MCP is enabled/configured.
var builtinSkillVisibility = map[string][]string{
	"api-recon": {"auto", "pentest", "worker"},
	// 逆向技能给「逆向漏洞挖掘」助手，也给任务流水线的 planner/worker：任务的 worker
	// 要能真的做逆向，否则"逆向"和"漏洞挖掘"就是两条互不相干的线——逆向页能看不能挖，
	// 任务能挖却调不动 REA。
	"reverse-engineer-anything": {"reverse", "planner", "worker"},
}

// builtinMCPVisibility 是内置 MCP 默认对哪些 agent 可见。
//
// rea 必须在这里：技能不再声明 `mcps: rea`（技能退回成纯说明），所以 MCP 能不能被
// 看到**完全取决于这张表**——少了这条播种，全新库里没有任何 agent 能看到 REA，
// 而 ToolAugment 里 `!directVisible && !skillGated` 会直接把 rea 跳过。
// 这三个是"会真正调 REA 干活"的 agent：逆向助手 + 任务流水线的规划者与执行者。
var builtinMCPVisibility = map[string][]string{
	"rea": {"reverse", "planner", "worker"},
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

// seedBuiltinMCPVisibility binds the shipped built-in MCP servers to their default
// agents. Insert-if-absent（ON CONFLICT DO NOTHING）：用户后来在界面上取消勾选，
// 重启不会被重新加上——与技能可见性、拦截规则的播种策略一致。
func (d *DB) seedBuiltinMCPVisibility() error {
	for serverName, agentKeys := range builtinMCPVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, enabled)
SELECT a.id, 'mcp', m.id, true
FROM agents a, mcp_servers m
WHERE a.key = $1 AND m.name = $2
ON CONFLICT DO NOTHING`, key, serverName); err != nil {
				return fmt.Errorf("mcp %s → agent %s: %w", serverName, key, err)
			}
		}
	}
	return nil
}

// seedDefaultInterceptRules inserts built-in safety intercept rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
func (d *DB) seedDefaultInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v1"); v == "done" {
		return nil
	}
	type rule struct {
		name     string
		target   string // tool_name | tool_input
		typ      string // string | regex
		pattern  string
		action   string
		message  string
		priority int
	}
	rules := []rule{
		// ── 系统破坏性命令 (priority 100) ──────────────────────────────────
		{
			name:     "[内置] 递归强制删除 rm -rf",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
			action:   "deny",
			message:  "禁止执行递归强制删除（rm -rf / rm --recursive），可能永久损坏系统或靶机环境",
			priority: 100,
		},
		{
			name:     "[内置] 删除系统关键目录",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
			action:   "deny",
			message:  "禁止删除系统关键路径",
			priority: 100,
		},
		{
			name:     "[内置] 磁盘格式化 mkfs",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bmkfs\b`,
			action:   "deny",
			message:  "禁止格式化磁盘（mkfs）",
			priority: 100,
		},
		{
			name:     "[内置] 覆写磁盘设备 dd",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "禁止使用 dd 覆写磁盘设备",
			priority: 100,
		},
		{
			name:     "[内置] Fork 炸弹",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `:\(\)\s*\{[^}]*:\|:`,
			action:   "deny",
			message:  "禁止执行 Fork 炸弹",
			priority: 100,
		},
		{
			name:     "[内置] 关机 / 重启",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
			action:   "deny",
			message:  "禁止执行关机或重启命令",
			priority: 100,
		},
		{
			name:     "[内置] 杀死全部进程",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
			action:   "deny",
			message:  "禁止 kill -9 -1 或 killall -9（杀死所有进程）",
			priority: 100,
		},
		{
			name:     "[内置] 磁盘擦除 shred / wipe",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "禁止对磁盘设备执行 shred/wipe 擦除",
			priority: 100,
		},
		{
			name:     "[内置] 清空防火墙规则",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
			action:   "deny",
			message:  "禁止清空防火墙规则（iptables -F / nft flush）",
			priority: 100,
		},
		// ── 数据库破坏性操作 (priority 90) ─────────────────────────────────
		{
			name:     "[内置] SQL DROP DATABASE / TABLE / SCHEMA",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
			action:   "deny",
			message:  "禁止执行 DROP 操作，可能不可逆地销毁数据库对象",
			priority: 90,
		},
		{
			name:     "[内置] SQL TRUNCATE",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
			action:   "deny",
			message:  "禁止执行 TRUNCATE，可能清空数据表所有数据",
			priority: 90,
		},
		{
			name:     "[内置] MongoDB drop / dropDatabase",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
			action:   "deny",
			message:  "禁止执行 MongoDB drop 操作",
			priority: 90,
		},
		{
			name:     "[内置] Redis FLUSHALL / FLUSHDB",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
			action:   "deny",
			message:  "禁止执行 Redis FLUSHALL / FLUSHDB，可能清空全部缓存数据",
			priority: 90,
		},
		// ── HTTP 破坏性请求 (priority 80) ──────────────────────────────────
		// Agent 发送 DELETE 请求的三种常见方式：
		//   1. curl -X DELETE / --request DELETE（Bash 工具直接执行或写入脚本）
		//   2. Python HTTP 客户端 .delete() 方法
		//   3. JS/通用脚本里的 method: 'DELETE' / method="DELETE"
		{
			name:     "[内置] curl / wget 发送 DELETE 请求",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
			action:   "deny",
			message:  "禁止通过 curl/wget 发送 HTTP DELETE 请求，可能删除目标系统数据",
			priority: 80,
		},
		{
			name:     "[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
			action:   "deny",
			message:  "禁止使用 Python HTTP 客户端发送 DELETE 请求",
			priority: 80,
		},
		{
			name:     "[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
			action:   "deny",
			message:  "禁止在脚本中声明并发送 HTTP DELETE 请求",
			priority: 80,
		},
		{
			name:     "[内置] 批量清空 / 清除接口路径",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
			action:   "deny",
			message:  "禁止调用批量清空或销毁类接口（/clear /wipe /flush /purge 等）",
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

// seedDefaultInterceptRulesV2 migrates the two safety patterns that used to be
// hard-coded in guard.go (destructive shell + data-exfil pipe) into ordinary
// intercept rules. Gated by its own flag so it also lands on DBs that already ran
// v1. Unlike the old guard.go floor, these are plain [内置] rules — the user can
// disable or delete them. The exfil rule ships DISABLED by default (its
// curl/wget/nc pipe pattern mis-fires on legitimate CTF/pentest reverse-shell and
// data-transfer pipes); enable it manually when exfil gating is actually wanted.
func (d *DB) seedDefaultInterceptRulesV2() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v2"); v == "done" {
		return nil
	}
	rules := []struct {
		name     string
		pattern  string
		action   string
		message  string
		enabled  bool
		priority int
	}{
		{
			name:     "[内置] 破坏性系统命令",
			pattern:  `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
			action:   "deny",
			message:  "破坏性命令被拒绝（rm -rf / / mkfs / dd / fork bomb / 关机重启 / 覆写磁盘设备）",
			enabled:  true,
			priority: 100,
		},
		{
			name:     "[内置] 数据外泄管道",
			pattern:  `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
			action:   "deny",
			message:  "疑似数据外泄管道被拒绝（命令输出经 curl/wget/nc 外传）",
			enabled:  false,
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v2", "done")
}

// seedDefaultInterceptRulesV3 adds the delete-endpoint path rule. The v1 HTTP rules
// only catch the DELETE *method* (curl -X DELETE, requests.delete(, method:'DELETE'),
// and v1's path rule covers only /clear /wipe /flush /purge /truncate /drop /destroy
// /factory-reset /reset-all — so a plain `curl 'http://t/api/user/delete?id=1'` (a
// delete endpoint reached with GET/POST, which is how most web apps expose deletion)
// slipped through every built-in rule. Own flag so it also lands on DBs that already
// ran v1/v2, where editing the v1 seed would have no effect.
//
// The pattern deliberately requires a separator after the verb so /delivery,
// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
// /delete-user do. destroy is re-covered here because v1's rule does not allow a
// suffix (/destroyAll was missed).
//
// Exported as a package const only so the seeded regex is unit-testable without a DB.
const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

func (d *DB) seedDefaultInterceptRulesV3() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v3"); v == "done" {
		return nil
	}
	const name = "[内置] 删除类接口路径"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name,
		deleteEndpointPathPattern,
		"禁止调用删除类接口（/delete /remove /unlink /erase 等），不论使用哪种 HTTP 方法——多数应用的删除接口用 GET/POST 就能触发，同样会真实删除目标数据",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v3", "done")
}

// reInterceptRule is one built-in gate on REA's live / destructive tool families.
// Kept as data (not inlined in the seed loop) so a test can compile the patterns
// against representative tool names without a database — a regex that silently
// stops matching would weaken the gate with no visible symptom.
type reInterceptRule struct {
	Name    string
	Pattern string
	Message string
	// MatchTarget is "tool_name" (default) or "tool_input". The latter exists
	// because REA's tools are skill-gated: the agent calls them through the
	// ExecuteExtraTool wrapper, so the tool_name rules above never see
	// `mcp__rea__observe_native_calls` — the real name only appears inside the
	// input JSON. Without these rules the whole §7 gate is bypassable, which was
	// only discovered by actually running an agent turn.
	MatchTarget string
}

// wrappedREAInputPrefix matches REA tool invocations made through the wrapper:
// {"params":{…},"tool_name":"mcp__rea__observe_native_calls"}. Key order is not
// guaranteed, so the rules below key on the tool_name suffix that always follows
// the field name.
const wrappedREAInputPrefix = `"tool_name"\s*:\s*"mcp__rea(_\w+)?__`

// reInterceptRules is the gate list itself. Matched on tool_name with the
// `^mcp__rea(_<executor>)?__` prefix so executors registered later (rea_win /
// rea_android / …, see design/re-dynamic-analysis.md) are covered without new// rules. Read-only families are deliberately absent — see seedREInterceptRules.
//
// 按【动词族】设闸而不是枚举工具名：一开始是枚举的，结果上游当初 207 个工具里有 14 个
// "真执行/真抓取/真落盘"的工具漏在闸门外（其中 start_adb_app、capture_web_screenshot、
// observe_native_*、extract_artifact 在旧版就已存在）。枚举法每次上游加一个调试器
// 都要人工补一次，迟早再漏；族规则只描述"什么算危险动作"。
// 仍刻意不设闸的是纯枚举类：list_*（含 list_adb_devices / list_cutter_sessions）。
// reVerbFamily 用一个危险动词族描述「什么算危险动作」，工具名去掉 mcp__rea__ 前缀
// 之后的正文即 Body。直调与包装调用两条匹配器都由它派生，所以一个族不可能只在一条
// 路上设闸——而这正是包装绕行发生的成因：族规则只写了 tool_name 那一半。
type reVerbFamily struct {
	Name    string
	Body    string
	Message string
}

func reVerbFamilies() []reVerbFamily {
	return []reVerbFamily{
		{
			Name:    "[内置] 逆向 · 附加/执行目标进程",
			Body:    `(start|resume|load|install|push)_\w+|act_on_build_\w+|stop_build_\w+|gdb_console|\w+_command`,
			Message: "逆向工具要真实附加/执行目标（Frida / GDB / Rizin / Cutter 调试会话、任意引擎命令、构建机上的动作，或向设备安装/写入），可能改变目标状态。请确认目标与动作都在授权范围内",
		},
		{
			Name:    "[内置] 逆向 · 运行时抓取",
			Body:    `capture_\w+|observe_\w+`,
			Message: "逆向工具要拉起并观察真实运行时（进程/浏览器/Electron/原生 UI），会执行目标。请确认授权范围",
		},
		{
			Name:    "[内置] 逆向 · 读取真实设备",
			Body:    `inspect_adb_device|pull_adb_\w+|read_adb_\w+`,
			Message: "逆向工具要读取真实设备（adb）：可能拉取设备上的应用与数据。请确认设备属于授权范围",
		},
		{
			Name:    "[内置] 逆向 · 落盘写入",
			Body:    `extract_\w+|export_\w+`,
			Message: "逆向工具要写入文件系统（提取产物/固件、导出证据或脚本）。请确认输出路径，避免覆盖已有证据",
		},
	}
}

func reInterceptRules() []reInterceptRule {
	var out []reInterceptRule
	for _, f := range reVerbFamilies() {
		out = append(out, reInterceptRule{
			Name:        f.Name,
			Pattern:     `^mcp__rea(_\w+)?__(` + f.Body + `)$`,
			Message:     f.Message,
			MatchTarget: "tool_name",
		})
	}
	return out
}

// reWrappedInterceptRules gates the SAME verb families as they arrive through the
// skill-gated wrapper.
//
// 技能门控让 REA 工具在解锁前对模型不可见，智能体只能经 ExecuteExtraTool 转手调用
// ——于是 tool 列是包装器名，上面那些 tool_name 规则永远匹配不到。实测：让智能体
// "用 observe_native_calls 观察这个样本"，它真的把样本跑起来了，而一张审批卡都没弹。
// 真实工具名出现在入参 JSON 里，所以这组规则匹配 tool_input。
func reWrappedInterceptRules() []reInterceptRule {
	var out []reInterceptRule
	for _, f := range reVerbFamilies() {
		out = append(out, reInterceptRule{
			Name:        f.Name + "（包装调用）",
			Pattern:     wrappedREAInputPrefix + `(` + f.Body + `)"`,
			Message:     f.Message,
			MatchTarget: "tool_input",
		})
	}
	return out
}

// seedREInterceptRules gates the destructive / live-target actions that the bundled
// REA MCP (~255 tools) introduces. Those tools have NO `tools` row, so they bypass
// the tools-table filter entirely (server/assembly.go) — the intercept rules are the
// only brake on them, since every call still passes guard's PreToolUse hook.
//
// The read-only families (inspect_* / list_* / trace_* / decompile / binary_session
// / open_binary) are deliberately NOT gated: wrapping all 255 tools in approvals
// would make reverse engineering unusable. Only the families that execute a real
// target, pull data off a real device, or write to disk are set to `ask`.
//
// Priority 70 keeps them below the built-in deny rules (100/90/80), so a deny still
// wins. Timeout is fail-closed (deny). Gated by its own settings flag so a user's
// later edit is never resurrected.
func (d *DB) seedREInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_re_rules_v1"); v == "done" {
		return nil
	}
	for _, r := range reInterceptRules() {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 70, 'tool_name', 'regex', $2, 'ask', $3, true, 600, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.Name, r.Pattern, r.Message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
	}
	return d.SetSetting("intercept_re_rules_v1", "done")
}

// reInterceptRulesV1Patterns are the narrow, name-enumerating patterns v1 shipped.
// Kept only so v2 can recognise an untouched v1 row (and leave an edited one alone).
var reInterceptRulesV1Patterns = []string{
	`^mcp__rea(_\w+)?__(start_frida_session|resume_frida_session|load_frida_script)$`,
	`^mcp__rea(_\w+)?__(capture_process_scenario|capture_browser_scenario|capture_electron_scenario|capture_native_ui_scenario|observe_web_execution|observe_javascript_runtime)$`,
	`^mcp__rea(_\w+)?__(inspect_adb_device|pull_adb_package|pull_adb_file|capture_adb_screen|read_adb_logcat)$`,
	`^mcp__rea(_\w+)?__(extract_firmware|export_evidence_bundle|export_web_scripts)$`,
}

// seedREInterceptRulesV2 widens the four built-in RE gates that v1 shipped as
// name-by-name enumerations. v1's list let 14 dynamic tools through — upstream REA
// grew whole debugger families (GDB / Rizin / Cutter) and even the version v1 was
// written against already had start_adb_app / capture_web_screenshot /
// observe_native_* / extract_artifact outside the gate. v2 replaces them with verb
// families, which do not need editing every time upstream adds a tool.
//
// Updated in place by name rather than inserted: the names are identical, and a
// second row of the same name would double every approval prompt. Only rows still
// carrying one of the v1 patterns are touched, so a rule the user rewrote stays
// theirs. Gated by its own flag.
func (d *DB) seedREInterceptRulesV2() error {
	if v, _, _ := d.GetSetting("intercept_re_rules_v2"); v == "done" {
		return nil
	}
	for _, r := range reInterceptRules() {
		if _, err := d.Exec(`
UPDATE intercept_rules SET pattern = $2, message = $3
WHERE name = $1 AND pattern = ANY($4)`,
			r.Name, r.Pattern, r.Message, reInterceptRulesV1Patterns); err != nil {
			return fmt.Errorf("widen rule %q: %w", r.Name, err)
		}
	}
	return d.SetSetting("intercept_re_rules_v2", "done")
}

// seedREInterceptRulesV3 closes the wrapper bypass.
//
// 技能门控把 REA 工具藏起来直到技能被引用，智能体因此经 ExecuteExtraTool 转手调用
// ——tool 列变成包装器名，v1/v2 那些匹配 tool_name 的规则一条都命中不了。实测后果：
// 让智能体"用 observe_native_calls 观察这个样本"，它真把样本跑起来了，全程零审批。
//
// 修法：同一批动词族再生成一组匹配 tool_input 的规则（真实工具名就写在入参 JSON
// 里）。名字带（包装调用）后缀，和直接调用那条并存，两条路都设闸。
// Gated by its own flag so a user's edit is never resurrected.
func (d *DB) seedREInterceptRulesV3() error {
	if v, _, _ := d.GetSetting("intercept_re_rules_v3"); v == "done" {
		return nil
	}
	for _, r := range reWrappedInterceptRules() {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 71, 'tool_input', 'regex', $2, 'ask', $3, true, 600, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.Name, r.Pattern, r.Message,
		); err != nil {
			return fmt.Errorf("wrapped rule %q: %w", r.Name, err)
		}
	}
	return d.SetSetting("intercept_re_rules_v3", "done")
}

// reInterceptRulesV2Body is the "附加/执行" family body shipped by v2/v3, before
// REA 6.9.0 added build-computer actions. Kept so v4 can recognise — and only
// touch — a row the user has not rewritten.
const reInterceptRulesV2Body = `(start|resume|load|install|push)_\w+|gdb_console|\w+_command`

// seedREInterceptRulesV4 widens the execution family for REA 6.9.0's build
// computer: act_on_build_computer runs tasks on a real build host and
// stop_build_capture ends a live capture, but the v2 body matched neither.
//
// Updated in place, and only when the pattern still equals the v2 one, so a
// rule the user rewrote stays theirs.
func (d *DB) seedREInterceptRulesV4() error {
	const flag = "intercept_re_rules_v4"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	// Family 0 is the execution family; reVerbFamilies keeps that order.
	f := reVerbFamilies()[0]
	rows := []struct{ name, old, pattern, message string }{
		{
			name:    f.Name,
			old:     `^mcp__rea(_\w+)?__(` + reInterceptRulesV2Body + `)$`,
			pattern: `^mcp__rea(_\w+)?__(` + f.Body + `)$`,
			message: f.Message,
		},
		{
			name:    f.Name + "（包装调用）",
			old:     wrappedREAInputPrefix + `(` + reInterceptRulesV2Body + `)"`,
			pattern: wrappedREAInputPrefix + `(` + f.Body + `)"`,
			message: f.Message,
		},
	}
	for _, r := range rows {
		if _, err := d.Exec(`
UPDATE intercept_rules SET pattern = $3, message = $4
WHERE name = $1 AND pattern = $2`,
			r.name, r.old, r.pattern, r.message); err != nil {
			return fmt.Errorf("widen rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}

// reaGateTools are the entries appended to intercept_enabled_tools so the REA
// families (and the wrapper that carries them) reach the rule matcher at all.
var reaGateTools = []string{"mcp__rea_*", "ExecuteExtraTool"}

// seedInterceptEnabledToolsREA appends the REA tool families to an already-saved
// intercept_enabled_tools list.
//
// guard 在规则匹配之前还有一层「这些工具进不进闸门系统」的白名单，不在名单里的直接
// 放行。默认名单是 Bash/Write 这类通用工具，REA 的整套工具——以及技能门控用来转发
// 它们的 ExecuteExtraTool——从来不在里面。后果：动词族规则尽管写得没错，却一次都没
// 被查询过。实测让智能体跑 observe_native_calls，样本真的被执行，零审批卡。
//
// 只追加、不覆盖：用户从名单里删掉的其它工具（比如刻意放行 Write）不会被复活。
// 已有安装才会走到这里；没保存过名单的安装用新默认值，本来就包含这几项。
func (d *DB) seedInterceptEnabledToolsREA() error {
	const flag = "intercept_enabled_tools_re_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	val, ok, err := d.GetSetting("intercept_enabled_tools")
	if err != nil {
		return fmt.Errorf("read enabled tools: %w", err)
	}
	if !ok {
		return d.SetSetting(flag, "done")
	}
	var names []string
	if json.Unmarshal([]byte(val), &names) != nil {
		return d.SetSetting(flag, "done") // 值坏了就别动它
	}
	have := make(map[string]bool, len(names))
	for _, n := range names {
		have[n] = true
	}
	changed := false
	for _, n := range reaGateTools {
		if !have[n] {
			names = append(names, n)
			changed = true
		}
	}
	if changed {
		b, err := json.Marshal(names)
		if err != nil {
			return err
		}
		if err := d.SetSetting("intercept_enabled_tools", string(b)); err != nil {
			return fmt.Errorf("append REA gate tools: %w", err)
		}
	}
	return d.SetSetting(flag, "done")
}

// seedBuiltinTaskTemplates ships a built-in preset so "对着一个交付产物挖洞" is a
// one-click task shape instead of something every user retypes. Gated by its own
// settings flag so a user's deletion is never resurrected on restart — same
// policy as the other built-in seeds. CreateTaskTemplate already dedupes by nkey,
// so this is safe to run on every boot.
func (d *DB) seedBuiltinTaskTemplates() error {
	if v, _, _ := d.GetSetting("builtin_task_templates_v1"); v == "done" {
		return nil
	}
	if _, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name:        "交付产物逆向",
		Description: "面向二进制 / 安装包 / 固件 / 脚本等交付产物：确认产物身份，还原关键逻辑，定位可被利用的缺陷。",
		Goal:        "对指定的交付产物完成逆向分析：先用指纹确认产物身份（SHA-256 / 格式 / 架构），再还原关键逻辑与数据流，定位可被利用的攻击面；在授权且运行环境具备时做动态验证。把确认的发现连同可复现证据写回，未证实的只记作存疑。",
	}); err != nil && !errors.Is(err, ErrTaskTemplateNameConflict) {
		return fmt.Errorf("seed 交付产物逆向 template: %w", err)
	}
	return d.SetSetting("builtin_task_templates_v1", "done")
}
