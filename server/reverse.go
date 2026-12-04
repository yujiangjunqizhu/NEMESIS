package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/config"
	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 逆向工作台：产物登记 + REA CLI 探测
// =====================================================================
//
// 这里刻意走 REA 的 CLI 而不是 MCP：工作台要的是"人能看懂的结构化结果"，
// CLI 的 --json 是稳定契约（成功 = evidence_id/subject/normalized_result，
// 失败 = 结构化错误信封 + exit 1），比面向 LLM 的工具结果好解析。

// reverseRootSettingKey holds the directory the workbench may read artifacts
// from. It is a settings row rather than a constant so an operator can point the
// workbench at wherever their samples actually live, without a rebuild.
const reverseRootSettingKey = "reverse.root_dir"

// defaultReverseRoot is where artifacts live unless configured otherwise.
func defaultReverseRoot() string { return filepath.Join(config.BaseDir(), "samples") }

// reverseRoot resolves the allowed root directory.
//
// The restriction exists because artifact paths are handed to REA, which runs
// local tooling (objdump, codesign, …) against them. With no root at all, this
// page would be an arbitrary-local-file reader for anything the server process
// can open. The default is the install's samples/ dir; operators can widen it.
func (s *Server) reverseRoot() string {
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(reverseRootSettingKey); ok {
			if p := strings.TrimSpace(v); p != "" {
				if abs, err := filepath.Abs(p); err == nil {
					return abs
				}
			}
		}
	}
	return defaultReverseRoot()
}

// resolveArtifactPath resolves a caller-supplied path against root and refuses
// anything escaping it. Both the joined and the symlink-resolved form are
// checked, so a symlink planted inside the root cannot reach outside it.
//
// Relative paths are taken as relative to root; absolute paths are accepted only
// when they already sit inside it.
// canonicalPath 解析路径中的符号链接，供 resolveArtifactPath 把两侧拉到同一形态。
//
// 目标不存在时逐级向上找最深的已存在祖先，再把剩下的段接回去——浏览目录时会经过尚未
// 创建的路径，不能因此判成"不可解析"。
func canonicalPath(p string) (string, error) {
	p = filepath.Clean(p)
	rest := ""
	for cur := p; ; {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur { // 已经到根目录还解析不了
			return "", fmt.Errorf("路径不可解析：%s", p)
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// resolveArtifactPath 把 p 解析成受 root 约束的绝对路径。
//
// 两侧必须走同一套规范化。原先 root 是词法路径、abs 却用 EvalSymlinks 解析后的路径去比，
// 于是在 macOS 上只要 root 含符号链接组件（/tmp、/var、/etc 全都是链接），根目录下的
// **普通文件**也会被判成越界，报的还是"符号链接指向之外"这种误导性的安全口径错误——
// 实测：把分析根目录设到 /tmp 下后，登记任何文件都被拒（可用性缺陷，不是逃逸）。
//
// 返回的是解析后的路径，后续打开也用它：检查用 real、打开用未解析的 abs 会留一个
// TOCTOU 窗口。
func resolveArtifactPath(root, p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("缺少 path")
	}
	canonRoot, err := canonicalPath(root)
	if err != nil {
		return "", fmt.Errorf("分析根目录不可用：%w", err)
	}
	abs := p
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, abs)
	}
	canonAbs, err := canonicalPath(abs)
	if err != nil {
		return "", err
	}
	if !pathInside(canonRoot, canonAbs) {
		return "", fmt.Errorf("只允许分析 %s 目录内的产物", root)
	}
	return canonAbs, nil
}

// pathInside reports whether candidate is root itself or sits beneath it.
func pathInside(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// relUnderRoot renders p relative to root, using "" for the root itself.
func relUnderRoot(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

// reaScriptPath mirrors the launcher the MCP seed points at.
func reaScriptPath() string { return filepath.Join(config.BaseDir(), "rea", "scripts", "rea.mjs") }

// reaRootDir 是本仓库内置 REA 的根目录。回收孤儿分析进程时用它做判据——Ghidra 的
// 命令行里带着 -scriptPath <reaRoot>/bridge/ghidra，据此只认我们自己拉起的那些。
func reaRootDir() string { return filepath.Join(config.BaseDir(), "rea") }

// reaEnvelope is the union of REA's success and failure JSON shapes. Success
// carries evidence_id/subject/normalized_result; failure carries code/message/
// remediation and exits non-zero. They are distinguished by which side is filled.
//
// Evidence format 2 (REA >= 6.10) nests the file identity under subject.identity;
// the format/architecture getters below read both that shape and the older flat
// one, so reading an envelope never silently yields empty values.
type reaEnvelope struct {
	EvidenceID string `json:"evidence_id"`
	Subject    struct {
		Identity *struct {
			SHA256       string `json:"sha256"`
			Format       string `json:"format"`
			Architecture string `json:"architecture"`
		} `json:"identity"`
		Name   string `json:"name"`
		Digest struct {
			SHA256 string `json:"sha256"`
		} `json:"digest"`
		Format       string `json:"format"`
		Architecture string `json:"architecture"`
		LocalPath    string `json:"local_path"`
	} `json:"subject"`
	Provider struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"provider"`
	Operation        string          `json:"operation"`
	NormalizedResult json.RawMessage `json:"normalized_result"`
	// failure side
	Code        string `json:"code"`
	Message     string `json:"message"`
	Remediation struct {
		Action string `json:"action"`
	} `json:"remediation"`
}

// subjectFormat returns the container format REA identified for the subject.
func (e reaEnvelope) subjectFormat() string {
	if e.Subject.Identity != nil {
		return e.Subject.Identity.Format
	}
	return e.Subject.Format
}

// subjectArchitecture returns the architecture of the selected subject.
func (e reaEnvelope) subjectArchitecture() string {
	if e.Subject.Identity != nil {
		return e.Subject.Identity.Architecture
	}
	return e.Subject.Architecture
}

// subjectSHA256 returns the SHA-256 of the analyzed file.
func (e reaEnvelope) subjectSHA256() string {
	if e.Subject.Identity != nil {
		return e.Subject.Identity.SHA256
	}
	return e.Subject.Digest.SHA256
}

// reaProcessEnv is the environment the REA CLI runs under: the process environment
// plus whatever the `rea` MCP server row declares.
//
// The MCP path already honours that row (connectMCP reads m.Env), so the workbench's
// CLI path must too — otherwise an analysis engine configured on the rea server
// (GHIDRA_INSTALL_DIR / JAVA_HOME / …) works for the agent but silently doesn't for
// the workbench, and the two paths disagree about what the toolchain is.
//
// Later entries win, so the server's own values override the process ones. Built as
// an ordered list with dedup because duplicate keys in a Unix env block have
// implementation-defined lookup behaviour.
// reaGhidraStartupTimeoutMS 是平台注入给 REA 的 Ghidra「导入 + 分析 + 就绪」绝对超时。
//
// REA 默认 330s（5.5 分钟）。对上百 MB 的二进制不够：超时后 REA 回 provider_timeout 的
// **硬失败**（不是"部分结果"），于是会话永远热不起来。20 分钟是实测见过的最大样本上的
// 安全余量，同时仍是有限值——真卡住时还能取消，不会永久占住会话。
const reaGhidraStartupTimeoutMS = "1200000"

// reaMaxCallBudget 是一次 REA MCP 工具调用的硬上限。
//
// 必须 ≥ reaGhidraStartupTimeoutMS：首次调用会触发引擎导入+分析，若平台这边先超时，
// 那次分析就被白白丢掉，而重试会**从头再来**——跑得越久越收敛不了。
const reaMaxCallBudget = 30 * time.Minute

func (s *Server) reaProcessEnv() []string {
	vars := map[string]string{}
	order := []string{}
	put := func(k, v string) {
		if _, seen := vars[k]; !seen {
			order = append(order, k)
		}
		vars[k] = v
	}
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i > 0 {
			put(kv[:i], kv[i+1:])
		}
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if servers, err := s.m.pg.ListMCP(); err == nil {
			for _, m := range servers {
				if m.Name != "rea" {
					continue
				}
				var kv map[string]string
				if json.Unmarshal(m.Env, &kv) != nil {
					break
				}
				for k, v := range kv {
					// 空白值不该变成"清空了这个变量"——用户没填就是没填。
					if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
						continue
					}
					put(k, v)
				}
				break
			}
		}
	}
	// 大产物的 Ghidra 分析会超过 REA 的默认 provider 超时，而那个超时是**硬失败**：
	// 实测 132MB 的 Electron Framework 跑到 5 分 31 秒被 provider_timeout 砍掉，于是
	// 会话预热永远完不成——审计端点等满 4 分钟后只回一句"符号表未就绪"，用户看到的是
	// "点了没反应"。这里注入一个更宽裕的默认值（20 分钟，覆盖实测见过的最大样本）；
	// 环境变量或 MCP 配置里已经显式设过就不覆盖，那是用户的选择。
	if _, set := vars["REA_GHIDRA_STARTUP_TIMEOUT_MS"]; !set {
		put("REA_GHIDRA_STARTUP_TIMEOUT_MS", reaGhidraStartupTimeoutMS)
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+vars[k])
	}
	return out
}

// runREAOp runs one REA CLI operation against a local file and maps the envelope
// onto a probe row. A structured refusal (engine missing, format not applicable)
// is recorded as `unavailable` with its remediation — that is REA answering the
// question, not REA failing. The parsed envelope is returned alongside so callers
// can read the subject (format/architecture) without re-parsing.
//
// label is what lands in the probe row; extra holds positional CLI arguments that
// come after the path (some operations take one, e.g. objdump's operation).
// REA 的 PE 资源解析默认只读前 64 MiB；这是调用方预算，不是机器上限。
// 超过预算时整条探测直接拒绝，285 MB 的安装包连资源目录都看不到。
// 这里按文件大小把预算抬到刚好覆盖文件（上限 512 MiB，REA 的硬天花板）。
const (
	reaDefaultFileBudget = 64 << 20
	reaMaxFileBudget     = 512 << 20
)

func (s *Server) runREAOp(ctx context.Context, artifactID int64, label, op, path string, extra ...string) (*db.ArtifactProbe, reaEnvelope) {
	p := &db.ArtifactProbe{ArtifactID: artifactID, Operation: label}
	timeout := 90 * time.Second
	if op == "inspect-pe-resources" {
		if st, statErr := os.Stat(path); statErr == nil && st.Size() > reaDefaultFileBudget {
			budget := st.Size() + 1<<20
			if budget > reaMaxFileBudget {
				budget = reaMaxFileBudget
			}
			extra = append(extra, "--max-file-bytes", strconv.FormatInt(budget, 10))
			// 读入量涨了近 5 倍，解析时间同理；90 秒只够小文件。
			timeout = 180 * time.Second
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	argv := append([]string{reaScriptPath(), op, path}, extra...)
	argv = append(argv, "--json")
	cmd := exec.CommandContext(ctx, "node", argv...)
	// REA 会把 Ghidra 拉成孙进程；只杀直接子进程会留下孤儿（见 isolateProcessGroup）。
	isolateProcessGroup(cmd)
	cmd.Env = s.reaProcessEnv()
	out, err := cmd.Output()
	if len(out) == 0 {
		p.Status = "error"
		p.Message = "REA 未返回任何输出"
		if err != nil {
			p.Message = "执行失败：" + err.Error()
		}
		return p, reaEnvelope{}
	}
	var env reaEnvelope
	if jsonErr := json.Unmarshal(out, &env); jsonErr != nil {
		p.Status = "error"
		p.Message = "REA 输出无法解析：" + jsonErr.Error()
		return p, reaEnvelope{}
	}

	p.EvidenceID = env.EvidenceID
	p.Provider = env.Provider.Name
	if env.EvidenceID != "" || len(env.NormalizedResult) > 0 {
		p.Status = "ok"
		p.Payload = env.NormalizedResult
		return p, env
	}
	// Structured refusal: keep the code/message/remediation verbatim.
	p.Status = "unavailable"
	p.Code = env.Code
	p.Message = env.Message
	p.Remediation = env.Remediation.Action
	return p, env
}

// reaProbe is one planned operation: the CLI subcommand, the label stored on the
// probe row (so the UI can distinguish e.g. two objdump operations), and any
// positional arguments that follow the path.
type reaProbe struct {
	op    string
	label string
	extra []string
}

// objdumpProbe builds one objdump view. The label carries the operation because
// ListArtifactProbes collapses to the newest row per operation — without the
// suffix every objdump view would overwrite the previous one.
func objdumpProbe(op string) reaProbe {
	return reaProbe{op: "inspect-with-objdump", label: "inspect-with-objdump " + op, extra: []string{op}}
}

// structureProbes are the objdump views every format supports. They are cheap
// next to a disassembly (kilobytes, not megabytes) and back the 结构/符号 tabs.
// A view that does not apply to a given format comes back as `unavailable`,
// which is an answer, not a failure.
func structureProbes() []reaProbe {
	return []reaProbe{
		objdumpProbe("file_headers"),
		objdumpProbe("section_headers"),
		objdumpProbe("symbols"),
	}
}

// artifactFanout asks REA for everything it can say about the file without being
// told what it is: it returns an inventory of observations plus the probes REA
// itself suggests next. Works on any artifact kind, so it leads every plan.
var artifactFanout = reaProbe{op: "inspect-artifact", label: "inspect-artifact"}

// probePlan picks the operations worth running for a detected format. Running an
// operation that cannot apply (PE resources on a Mach-O) only produces noise, and
// REA is explicit about which formats each operation accepts.
func probePlan(format string) []reaProbe {
	switch {
	case strings.HasPrefix(format, "mach-o"):
		// Universal/fat containers must be thinned before some ops accept them;
		// list-architectures and inspect-signature both handle fat binaries.
		if format == "mach-o" {
			return append([]reaProbe{
				artifactFanout,
				// inspect-macho 比 objdump 的节表细：段表、加载命令、UUID、入口点。
				{op: "inspect-macho", label: "inspect-macho"},
				{op: "inspect-signature", label: "inspect-signature"},
				{op: "inspect-go-binary", label: "inspect-go-binary"},
				// 对非 Rust 也给出 bits / byte order，是 list-architectures 不给的身份信息。
				{op: "inspect-rust-binary", label: "inspect-rust-binary"},
			}, structureProbes()...)
		}
		return append([]reaProbe{
			artifactFanout,
			{op: "inspect-macho", label: "inspect-macho"},
			{op: "inspect-signature", label: "inspect-signature"},
		}, structureProbes()...)
	case strings.HasPrefix(format, "pe"):
		return append([]reaProbe{
			artifactFanout,
			{op: "inspect-pe-resources", label: "inspect-pe-resources"},
			{op: "inspect-managed-artifact", label: "inspect-managed-artifact"},
		}, structureProbes()...)
	case format == "apk":
		// APK 是 zip 容器，objdump 那组不适用；用 JADX provider 只读解析
		// manifest / 类清单，不执行 APK。
		return []reaProbe{
			artifactFanout,
			{op: "inspect-android-package", label: "inspect-android-package"},
		}
	default: // elf, wasm, 未知格式
		return append([]reaProbe{
			artifactFanout,
			{op: "inspect-binary-layout", label: "inspect-binary-layout"},
			{op: "inspect-go-binary", label: "inspect-go-binary"},
			{op: "inspect-rust-binary", label: "inspect-rust-binary"},
		}, structureProbes()...)
	}
}

// typeProbes are operations that only apply to particular file kinds, so they are
// chosen from the path rather than the detected binary format. Running them on the
// wrong kind just yields unsupported_target / capability_unavailable.
//
// App-bundle operations (inspect-plist, inspect-keyed-archive,
// inspect-asset-catalog) are deliberately absent: they want a directory, and the
// workbench registers files (identity is the sha256 of one file's bytes).
func typeProbes(path string) []reaProbe {
	lower := strings.ToLower(path)
	for _, ext := range []string{".sqlite", ".sqlite3", ".db"} {
		if strings.HasSuffix(lower, ext) {
			return []reaProbe{{op: "inspect-sqlite-database", label: "inspect-sqlite-database"}}
		}
	}
	return nil
}

// detectFormatByMagic reads the file's own magic bytes to name its container
// format. Provider-independent on purpose — see runArtifactProbes for why the
// probe-based detection cannot be the only source.
func detectFormatByMagic(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var b [4]byte
	if _, err := io.ReadFull(f, b[:]); err != nil {
		return ""
	}
	switch {
	case b[0] == 'M' && b[1] == 'Z':
		return "pe"
	case b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F':
		return "elf"
	case b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && b[3] == 0xbe:
		return "mach-o-universal" // fat 容器
	case b[0] == 0xfe && b[1] == 0xed && b[2] == 0xfa:
		return "mach-o" // 32/64 位 big-endian 魔数
	case b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe:
		return "mach-o" // 64 位 little-endian
	case b[0] == 0xce && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe:
		return "mach-o" // 32 位 little-endian
	case b[0] == 0x00 && b[1] == 'a' && b[2] == 's' && b[3] == 'm':
		return "wasm"
	case b[0] == 'P' && b[1] == 'K' && b[2] == 0x03 && b[3] == 0x04:
		return "zip"
	}
	return ""
}

// runArtifactProbes runs the identity probe first (it is the only source of the
// format), records it, then runs the format-appropriate set.
func (s *Server) runArtifactProbes(ctx context.Context, a *db.Artifact) error {
	ident, env := s.runREAOp(ctx, a.ID, "list-architectures", "list-architectures", a.Path)
	if err := s.m.pg.SaveArtifactProbe(ident); err != nil {
		return err
	}
	format, arch := env.subjectFormat(), env.subjectArchitecture()
	// list-architectures 走 macOS 原生工具（Hopper 系），**不认 PE**：拿一个 Windows
	// 安装包问它，得到的是 capability_unavailable，格式空着。那样探测计划会落到
	// "未知格式"分支，PE 专用的 inspect-pe-resources / inspect-managed-artifact 永远
	// 不会跑，而用户看到的原因还是那条与 PE 无关的 pwntools 提示。
	//
	// 所以用一个不依赖任何 provider 的来源兜底：文件自己的魔数。
	if format == "" {
		format = detectFormatByMagic(a.Path)
	}
	// APK 与普通 zip 的魔数相同，靠扩展名区分；list-architectures 对 APK
	// 可能只报 zip 或不报，所以这里覆盖成 apk 才能选中 JADX 探测。
	if strings.HasSuffix(strings.ToLower(a.Path), ".apk") {
		format = "apk"
	}
	if err := s.m.pg.SetArtifactIdentity(a.ID, format, arch); err != nil {
		return err
	}
	plan := append(probePlan(format), typeProbes(a.Path)...)
	// 清掉新计划里没有的旧探测：重探是"替换探测集"，不是往上叠。否则换了计划之后，
	// 旧计划的答案会一直挂在界面上（例如按"未知格式"采过 inspect-binary-layout 的
	// 文件，重新探测成 PE 之后那条仍会显示，看着像跑过 Linux 分析）。
	keep := make([]string, 0, len(plan)+2)
	keep = append(keep, ident.Operation, containerEntriesProbeLabel)
	for _, pr := range plan {
		keep = append(keep, pr.label)
	}
	if _, err := s.m.pg.ClearArtifactProbesExcept(a.ID, keep); err != nil {
		return err
	}
	for _, pr := range plan {
		got, _ := s.runREAOp(ctx, a.ID, pr.label, pr.op, a.Path, pr.extra...)
		if err := s.m.pg.SaveArtifactProbe(got); err != nil {
			return err
		}
	}
	// 容器条目是平台原生探测（不经过 REA）：安装包/ASAR 的内层文件是后续分析的
	// 入口，REA 的 artifact graph 对 NSIS 这类容器不建模。失败不阻断登记——条目
	// 只是导航信息，静态探测已经完成。
	if p := s.containerEntriesProbe(ctx, a); p != nil {
		if err := s.m.pg.SaveArtifactProbe(p); err != nil {
			return err
		}
	}
	return nil
}

// hashAndStat fingerprints the bytes; the digest is the artifact's identity.
func hashAndStat(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ---- HTTP handlers -------------------------------------------------

type reverseArtifactRequest struct {
	Path string `json:"path"`
	Name string `json:"name"`
	Note string `json:"note"`
}

// reverseBrowse lists one directory under the allowed root, so the UI can offer a
// real file picker instead of asking the operator to type absolute paths.
func (s *Server) reverseBrowse(w http.ResponseWriter, r *http.Request) {
	root := s.reverseRoot()
	rel := strings.TrimSpace(r.URL.Query().Get("path"))
	abs := root
	if rel != "" {
		var err error
		if abs, err = resolveArtifactPath(root, rel); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		// A missing root is not an error — it just means nothing is dropped yet.
		if abs == root {
			writeJSON(w, 200, map[string]any{"root": root, "path": "", "dirs": []any{}, "files": []any{}})
			return
		}
		writeErr(w, 400, "无法读取目录："+err.Error())
		return
	}
	dirs := make([]map[string]any, 0, 8)
	files := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		full := filepath.Join(abs, e.Name())
		if e.IsDir() {
			dirs = append(dirs, map[string]any{"name": e.Name(), "path": relUnderRoot(root, full)})
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, map[string]any{
			"name":       e.Name(),
			"path":       relUnderRoot(root, full),
			"abs":        full,
			"size_bytes": info.Size(),
		})
	}
	// Directories first, then files, each alphabetically: the picker reads the
	// same way every time.
	sort.Slice(dirs, func(i, j int) bool { return dirs[i]["name"].(string) < dirs[j]["name"].(string) })
	sort.Slice(files, func(i, j int) bool { return files[i]["name"].(string) < files[j]["name"].(string) })

	parent := ""
	if abs != root {
		parent = relUnderRoot(root, filepath.Dir(abs))
	}
	writeJSON(w, 200, map[string]any{
		"root": root, "path": relUnderRoot(root, abs), "parent": parent,
		"dirs": dirs, "files": files,
	})
}

// reverseGetRoot / reverseSetRoot expose the allowed root as a setting.
func (s *Server) reverseGetRoot(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"root":         s.reverseRoot(),
		"default_root": defaultReverseRoot(),
	})
}

func (s *Server) reverseSetRoot(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Root string `json:"root"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	p := strings.TrimSpace(req.Root)
	if p == "" {
		// Empty means "back to the built-in default".
		if err := pg.SetSetting(reverseRootSettingKey, ""); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"root": s.reverseRoot(), "default_root": defaultReverseRoot()})
		return
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		writeErr(w, 400, "路径无效："+err.Error())
		return
	}
	st, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 400, "目录不存在："+abs)
		return
	}
	if !st.IsDir() {
		writeErr(w, 400, "必须是一个目录："+abs)
		return
	}
	if err := pg.SetSetting(reverseRootSettingKey, abs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"root": abs, "default_root": defaultReverseRoot()})
}

// reverseRegisterArtifact registers a product by path, then probes it. The same
// bytes registered twice updates the existing row (digest is the identity).
func (s *Server) reverseRegisterArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req reverseArtifactRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	abs, err := resolveArtifactPath(s.reverseRoot(), req.Path)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	st, err := os.Stat(abs)
	if err != nil || st.IsDir() {
		writeErr(w, 400, "产物不存在或不是文件")
		return
	}
	sum, size, err := hashAndStat(abs)
	if err != nil {
		writeErr(w, 500, "计算摘要失败："+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = filepath.Base(abs)
	}
	a, err := pg.UpsertArtifact(&db.Artifact{
		Name: name, Path: abs, SHA256: sum, SizeBytes: size, Note: strings.TrimSpace(req.Note),
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Probing is slow (real subprocesses); bound it and report what we got.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.runArtifactProbes(ctx, a); err != nil {
		writeErr(w, 500, "探测失败："+err.Error())
		return
	}
	// 登记成功即预热 Ghidra 会话（后台，不占请求）：审计/面板首个请求就不用撞
	// 30 秒的冷启动——那会被 Next 开发代理掐断。
	s.WarmREASession(a.Path)
	fresh, _ := pg.GetArtifact(a.ID)
	probes, _ := pg.ListArtifactProbes(a.ID)
	writeJSON(w, 200, db.ArtifactWithProbes{Artifact: *fresh, Probes: probes})
}

func (s *Server) reverseListArtifacts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListArtifacts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 样本被移走或删除后，列表里的那一行看起来毫无异常，只有点进内存/调试才会撞上一句
	// 看不懂的报错。这里把"文件已不在"的产物 id 一并给出，让列表能直接标出来。
	// 它是磁盘上的现状而不是产物的属性，所以不写进 Artifact，也不落库。
	missing := make([]int64, 0)
	for _, a := range items {
		if a != nil && artifactFileMissing(a.Path) {
			missing = append(missing, a.ID)
		}
	}
	writeJSON(w, 200, map[string]any{"artifacts": items, "missing": missing})
}

func (s *Server) reverseGetArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	a, err := pg.GetArtifact(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeErr(w, 404, "产物不存在")
		return
	}
	probes, err := pg.ListArtifactProbes(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, db.ArtifactWithProbes{Artifact: *a, Probes: probes})
}

// reverseArtifactFindings lists the findings bound to one artifact — the
// "按产物看漏洞" view. Reuses the shared findings filter path so status/severity
// triage on the page matches the global list.
func (s *Server) reverseArtifactFindings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	q := r.URL.Query()
	page := findingPaginationParam(q.Get("page"), 1, 0)
	limit := findingPaginationParam(q.Get("limit"), 20, 100)
	filter := db.FindingFilter{ArtifactID: &id, Status: normFilter(q.Get("status")),
		Severity: normFilter(q.Get("severity")), Query: q.Get("q")}
	fs, total, err := pg.ListFindingsPage(filter, page, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assets := s.resolveFindingAssets(fs)
	artifacts := s.resolveFindingArtifacts(fs)
	out := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		out = append(out, findingFromDB(f, assets, artifacts))
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": total, "page": page, "page_size": limit})
}

func (s *Server) reverseReprobeArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	a, err := pg.GetArtifact(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeErr(w, 404, "产物不存在")
		return
	}
	// Re-check the path every time: the file may have been replaced underneath us.
	if _, err := resolveArtifactPath(s.reverseRoot(), a.Path); err != nil {
		writeErr(w, 400, "产物路径已不在允许分析的目录内")
		return
	}
	// 样本已不在磁盘上时必须拒绝。重新探测会用新记录替换旧的（ListArtifactProbes 取每个
	// 操作的最新一条），文件不在时跑出来的全是一批 unavailable，于是把登记时采集到的
	// 节表、符号表全部盖掉——实测一个 Mach-O 就这样丢了 2.4 MB 的符号表。
	// 那些旧结果仍然有效，留着比换成一排失败有用得多。
	if artifactFileMissing(a.Path) {
		writeErr(w, 409, "样本文件已不在磁盘上，无法重新探测。已有的分析结果已保留；把文件放回原处后再试，或重新登记它现在的位置。")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.runArtifactProbes(ctx, a); err != nil {
		writeErr(w, 500, "探测失败："+err.Error())
		return
	}
	// 同登记：探测完成后预热 Ghidra 会话，后续审计/面板请求不撞冷启动。
	s.WarmREASession(a.Path)
	fresh, _ := pg.GetArtifact(id)
	probes, _ := pg.ListArtifactProbes(id)
	writeJSON(w, 200, db.ArtifactWithProbes{Artifact: *fresh, Probes: probes})
}

func (s *Server) reverseDeleteArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	if err := pg.DeleteArtifact(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}
