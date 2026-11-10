package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func decodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(s))
}

// =====================================================================
// 二进制 fuzzing（AFL++，实验性）
// =====================================================================
//
// 用执行器里的 AFL++ 直接跑 ELF 本体：有 qemu_mode 时走 -Q 拿覆盖率反馈，
// 否则退回 -n（dumb mode，靠种子与字典把变异引到解析路径上）。
//
// 这是崩溃分诊，不是漏洞证明——能回答「这个二进制在畸形输入下会不会崩」，
// 不能回答「覆盖率走到哪」，也不覆盖 PE / Mach-O / 不同架构的 ELF。
//
// 安全边界与 observe 相同：样本只在执行器里执行；目标路径先核对 SHA-256 再运行；
// 每次会话使用独立目录，崩溃样本复制到 /var/crash 供取证。

const (
	binFuzzRoot      = "/tmp/nemesis-fuzzbin"
	binFuzzMaxTarget = 512 << 20
	binFuzzMaxSeed   = 64 << 10
	binFuzzMaxSeeds  = 16
	binFuzzMaxDict   = 200
	binFuzzMaxCrash  = 20 // 参与归因的候选上限（AFL 无覆盖率时会存上千份重复崩溃）
	binFuzzReported  = 5  // 去重后展示的崩溃上限
)

type fuzzDirs struct {
	root   string
	in     string
	out    string
	target string
}

// fuzzToolchain is what the executor actually has. AFL++ built from source with
// qemu_mode gives coverage-guided binary fuzzing (-Q); the distro package often
// ships only dumb mode (-n). Detect once per session and say which one ran.
type fuzzToolchain struct {
	AFLPath string
	AFLDir  string
	QEMU    bool
}

func (s *Server) detectFuzzToolchain(ctx context.Context) fuzzToolchain {
	s.fuzzToolMu.Lock()
	if s.fuzzTool.AFLPath != "" && time.Since(s.fuzzToolAt) < time.Minute {
		tc := s.fuzzTool
		s.fuzzToolMu.Unlock()
		return tc
	}
	s.fuzzToolMu.Unlock()

	tc := fuzzToolchain{}
	out, _ := s.executorRun(ctx, "for p in /tmp/AFLplusplus/afl-fuzz /opt/afl-qemu/afl-fuzz /usr/local/bin/afl-fuzz /usr/bin/afl-fuzz; do [ -x \"$p\" ] && { echo \"$p\"; break; }; done")
	tc.AFLPath = firstLine(strings.TrimSpace(out), 300)
	if tc.AFLPath == "" {
		if p, err := s.executorRun(ctx, "command -v afl-fuzz 2>/dev/null"); err == nil {
			tc.AFLPath = firstLine(strings.TrimSpace(p), 300)
		}
	}
	if tc.AFLPath == "" {
		tc.AFLPath = "afl-fuzz"
	}
	dirs := []string{}
	if filepath.IsAbs(tc.AFLPath) {
		dirs = append(dirs, filepath.Dir(tc.AFLPath))
	}
	dirs = append(dirs, "/opt/afl-qemu", "/usr/local/lib/afl", "/usr/lib/afl")
	var probe strings.Builder
	probe.WriteString("for d in")
	for _, d := range dirs {
		probe.WriteString(" ")
		probe.WriteString(shellQuote(d))
	}
	probe.WriteString("; do [ -x \"$d/afl-qemu-trace\" ] && { echo \"$d\"; break; }; done")
	qemuDir, _ := s.executorRun(ctx, probe.String())
	qemuDir = strings.TrimSpace(qemuDir)
	if qemuDir != "" {
		tc.QEMU = true
		tc.AFLDir = qemuDir
	}
	s.fuzzToolMu.Lock()
	s.fuzzTool = tc
	s.fuzzToolAt = time.Now()
	s.fuzzToolMu.Unlock()
	return tc
}

func defaultFuzzDirs() fuzzDirs {
	return fuzzDirs{
		root:   binFuzzRoot,
		in:     binFuzzRoot + "/in",
		out:    binFuzzRoot + "/out",
		target: binFuzzRoot + "/target",
	}
}

// fuzzDirsFor gives each fuzz session its own tree. Fixed paths let two
// concurrent sessions delete each other's corpus/artifacts and swap the target
// binary between attribution and replay.
func fuzzDirsFor(runID string) fuzzDirs {
	root := binFuzzRoot + "-" + runID
	return fuzzDirs{
		root:   root,
		in:     root + "/in",
		out:    root + "/out",
		target: root + "/target",
	}
}

func newFuzzRunID() string {
	return strconv.FormatInt(time.Now().UnixNano(), 10)
}

// cleanupExecutorDir removes a per-session directory after the run. Uses a fresh
// background context: the request context is often already cancelled by then.
func (s *Server) cleanupExecutorDir(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = s.executorRun(ctx, "rm -rf "+shellQuote(dir))
}

// buildBinaryFuzzCommand assembles the AFL++ invocation. It is pure so the
// argument/placeholder rules can be tested without Docker.
func buildBinaryFuzzCommand(target string, req *fuzzRequest, seconds int, d fuzzDirs, dictPath string, tc fuzzToolchain) (string, string) {
	timeoutMS := req.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = 1000
	}
	if timeoutMS > 30000 {
		timeoutMS = 30000
	}

	args := req.Args
	if req.Stdin {
		for _, arg := range args {
			if strings.Contains(arg, "@@") {
				return "", "stdin=true 时 argv 不能包含 @@"
			}
		}
	} else {
		if len(args) == 0 {
			args = []string{"@@"}
		}
		hasPlaceholder := false
		for _, arg := range args {
			if strings.Contains(arg, "@@") {
				hasPlaceholder = true
			}
		}
		if !hasPlaceholder {
			return "", "binary 模式需要 argv 中含 @@（输入文件占位符），或设置 stdin=true"
		}
	}

	var b strings.Builder
	if err := writeFuzzEnv(&b, req.Env); err != nil {
		return "", err.Error()
	}
	// 有 qemu_mode 时用 -Q 拿覆盖率反馈；没有就退回 -n（无覆盖率）。关闭
	// UI/亲和性，容器里没有 cpufreq 可管，core_pattern 也可能指向容器外的
	// 处理程序，这些都只影响 fuzzer 自检而非结果。
	b.WriteString("AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 ")
	b.WriteString("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 ")
	aflPath := tc.AFLPath
	if aflPath == "" {
		aflPath = "afl-fuzz"
	}
	// AFL_PATH 必须在 timeout 之前：`timeout N AFL_PATH=...` 会把赋值当成要执行的命令。
	if tc.QEMU && tc.AFLDir != "" {
		b.WriteString("AFL_PATH=")
		b.WriteString(shellQuote(tc.AFLDir))
		b.WriteString(" ")
	}
	b.WriteString("timeout ")
	b.WriteString(strconv.Itoa(seconds + 30))
	b.WriteString(" ")
	if tc.QEMU && tc.AFLDir != "" {
		b.WriteString(shellQuote(aflPath))
		b.WriteString(" -Q -i ")
	} else {
		b.WriteString(shellQuote(aflPath))
		b.WriteString(" -n -i ")
	}
	b.WriteString(shellQuote(d.in))
	b.WriteString(" -o ")
	b.WriteString(shellQuote(d.out))
	b.WriteString(" -m none -t ")
	b.WriteString(strconv.Itoa(timeoutMS))
	b.WriteString(" -V ")
	b.WriteString(strconv.Itoa(seconds))
	if dictPath != "" {
		b.WriteString(" -x ")
		b.WriteString(shellQuote(dictPath))
	}
	b.WriteString(" -- ")
	b.WriteString(shellQuote(target))
	for _, arg := range args {
		b.WriteString(" ")
		b.WriteString(shellQuote(arg))
	}
	return b.String(), ""
}

func writeFuzzEnv(b *strings.Builder, env map[string]string) error {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !validEnvName(k) {
			return fmt.Errorf("环境变量名不合法：%q", k)
		}
		v := env[k]
		if len(v) > 4096 || strings.ContainsAny(v, "\x00\n\r") {
			return fmt.Errorf("环境变量 %s 的值不合法（上限 4096 字节，且不能含换行）", k)
		}
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(shellQuote(v))
		b.WriteString(" ")
	}
	return nil
}

func validEnvName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i, r := range name {
		if r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

// substituteInput replaces every @@ with the input path, matching AFL's own
// substitution so a crash can be replayed with the same argv shape.
func substituteInput(args []string, input string) []string {
	out := make([]string, len(args))
	for i, arg := range args {
		out[i] = strings.ReplaceAll(arg, "@@", input)
	}
	return out
}

// fuzzTargetIsContainerPath reports whether an artifact path is already the
// executor's read-only sample mount. Clean first: `/samples/../etc/passwd` is a
// lexically valid prefix but escapes the mount, so it must not be trusted as a
// container path.
func fuzzTargetIsContainerPath(p string) bool {
	p = filepath.Clean(p)
	return p == "/samples" || strings.HasPrefix(p, "/samples/")
}

// executorArchMismatch compares `file -b` output with `uname -m`. Only known
// architectures are judged; unknown values fall through so we never block a
// legitimate target on parsing noise.
func executorArchMismatch(fileKind, executorArch string) (bool, string) {
	f := strings.ToLower(fileKind)
	e := strings.ToLower(strings.TrimSpace(executorArch))
	namesAArch64 := strings.Contains(f, "aarch64") || strings.Contains(f, "arm64")
	namesX86 := strings.Contains(f, "x86-64") || strings.Contains(f, "x86_64") ||
		strings.Contains(f, "amd64") || strings.Contains(f, "i386") || strings.Contains(f, "i686")
	switch {
	case strings.Contains(e, "aarch64") || strings.Contains(e, "arm64"):
		return namesX86 && !namesAArch64, "aarch64"
	case e == "x86_64" || e == "amd64" || strings.Contains(e, "x86"):
		return namesAArch64 && !namesX86, "x86_64"
	}
	return false, ""
}

// normalizeDictLine accepts both AFL's `name="value"` and a bare token, which
// is what an operator is likely to paste.
func normalizeDictLine(line string) string {
	// 只去行尾换行：token 里的空格（例如 "GET "）是有意义的，TrimSpace 会把它吃掉。
	line = strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(line) == "" {
		return ""
	}
	if strings.Contains(line, `"`) {
		return line
	}
	line = strings.ReplaceAll(line, `\`, `\\`)
	line = strings.ReplaceAll(line, `"`, `\"`)
	return `"` + line + `"`
}

func parseAFLStats(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:i])
		value := strings.TrimSpace(line[i+1:])
		if key != "" && value != "" {
			out[key] = value
		}
	}
	return out
}

func formatAFLStats(s map[string]string) string {
	keys := []string{"run_time", "execs_done", "execs_per_sec", "paths_total", "saved_crashes", "saved_hangs", "cycles_done"}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if v, ok := s[k]; ok {
			parts = append(parts, k+"="+v)
		}
	}
	return strings.Join(parts, " ")
}

// atoiOr returns the parsed value or def; AFL writes some counters as floats.
func atoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return def
	}
	return int(f)
}

func (s *Server) runBinaryFuzzSession(ctx context.Context, a *db.Artifact, req *fuzzRequest, seconds int) *fuzzResult {
	res := &fuzzResult{Status: "error"}
	if !s.executorReachable(ctx) {
		res.Message = "Linux 执行器不可用。二进制 fuzzing 只在执行器容器里跑，启动方式见 docker-compose.executor.yml 头部注释。"
		return res
	}

	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = strings.TrimSpace(a.Path)
	}
	if target == "" {
		res.Message = "产物没有文件路径；请在请求里显式给出 target。"
		return res
	}
	target = filepath.Clean(target)
	// 与登记/观察同一条边界：调用方不能借 target 把任意本机文件送进执行器。
	// 执行器的只读样本挂载点（/samples/...）是部署时显式配置的，单独放行。
	if !fuzzTargetIsContainerPath(target) {
		resolved, err := resolveArtifactPath(s.reverseRoot(), target)
		if err != nil {
			res.Message = "target 只允许分析根目录内的文件：" + err.Error()
			return res
		}
		target = resolved
	}

	d := fuzzDirsFor(newFuzzRunID())
	defer s.cleanupExecutorDir(d.root)
	if out, err := s.executorRun(ctx, "rm -rf "+shellQuote(d.root)+" && mkdir -p "+shellQuote(d.in)+" "+shellQuote(d.out)); err != nil && strings.TrimSpace(out) == "" {
		res.Message = "无法准备执行器工作目录：" + err.Error()
		return res
	}

	containerTarget, msg := s.stageBinaryTarget(ctx, a, target, d.target)
	if msg != "" {
		res.Message = msg
		return res
	}

	kind, _ := s.executorRun(ctx, "file -b "+shellQuote(containerTarget))
	kind = strings.TrimSpace(kind)
	if kind == "" {
		res.Message = "执行器里没有 file 命令，无法判断目标格式；" + s.executor().Hint()
		return res
	}
	if !strings.Contains(kind, "ELF") {
		res.Message = fmt.Sprintf("纯二进制 fuzz 目前只支持 Linux ELF；该文件是「%s」。PE 需要 Wine/Windows 执行器，Mach-O 需要 macOS 执行器。", firstLine(kind, 160))
		return res
	}
	// 执行器架构必须与目标一致：aarch64 执行器上的 x86_64 样本会被 exec 直接拒绝，
	// 若不在这里讲清楚，归因会以「clean / AFL 起不来」的误导性结论收场。
	if arch, aerr := s.executor().Arch(ctx); aerr == nil {
		if mismatch, want := executorArchMismatch(kind, arch); mismatch {
			res.Message = fmt.Sprintf("目标架构与执行器不匹配：目标是「%s」，执行器是 %s。请改用 %s 执行器（NEMESIS_EXECUTOR_MODE/SSH 指过去），或换成同架构样本。",
				firstLine(kind, 120), arch, want)
			return res
		}
	}
	if _, err := s.executorRun(ctx, "chmod +x "+shellQuote(containerTarget)); err != nil {
		res.Message = "无法给目标加执行位：" + err.Error()
		return res
	}

	if _, seedMsg := s.writeFuzzSeeds(ctx, req, d.in); seedMsg != "" {
		res.Message = seedMsg
		return res
	}
	dictPath, dictMsg := s.writeFuzzDict(ctx, req, d.root+"/dict.txt")
	if dictMsg != "" {
		res.Message = dictMsg
		return res
	}

	tc := s.detectFuzzToolchain(ctx)
	cmd, msg := buildBinaryFuzzCommand(containerTarget, req, seconds, d, dictPath, tc)
	if msg != "" {
		res.Message = msg
		return res
	}
	coverage := "无覆盖率（AFL++ dumb mode）"
	if tc.QEMU {
		coverage = "覆盖率引导（AFL++ QEMU）"
		res.Engine = "afl-qemu"
	} else {
		res.Engine = "afl-dumb"
	}
	res.Message = "fuzz 引擎：" + coverage
	fout, ferr := s.executorRun(ctx, cmd)
	if ferr != nil && strings.TrimSpace(fout) == "" {
		res.Message = "AFL++ 启动失败：" + ferr.Error()
		return res
	}
	res.Log = firstLine(fout, 2000)

	instance, _ := s.executorRun(ctx, "if [ -d "+shellQuote(d.out+"/default")+" ]; then echo "+shellQuote(d.out+"/default")+"; else echo "+shellQuote(d.out)+"; fi")
	instance = strings.TrimSpace(instance)
	if instance == "" {
		instance = d.out
	}
	statsRaw, _ := s.executorRun(ctx, "cat "+shellQuote(instance+"/fuzzer_stats")+" 2>/dev/null")
	stats := parseAFLStats(statsRaw)
	if len(stats) > 0 {
		res.Stats = formatAFLStats(stats)
	}

	// 种子直接崩溃时 AFL 会中止 dry run，不会生成 crashes 目录。这种「一进来就崩」
	// 本身是结论，先把种子当候选复现。
	if len(stats) == 0 && strings.Contains(fout, "crashes the target") {
		candidates, _ := s.executorRun(ctx, "find "+shellQuote(d.in)+" -maxdepth 1 -type f | sort | head -"+strconv.Itoa(binFuzzReported))
		res.Crashes = s.triageBinaryCrashes(ctx, req, containerTarget, splitLines(candidates))
		res.Status = "ok"
		res.Message = fmt.Sprintf("种子本身就能让目标崩溃；已复现 %d 个（%s）。", len(res.Crashes), coverage)
		if len(res.Crashes) == 0 {
			res.Status = "clean"
			res.Message = "AFL 认为种子会让目标崩溃，但复现时没有拿到稳定的失败信号；请检查种子与目标参数。"
		}
		return res
	}

	// 没有 stats 也没有“种子崩溃”提示，说明 AFL 没真正跑起来（参数错、QEMU
	// 缺库、输出目录不可写等）。不能把这种情况当成 clean。
	if len(stats) == 0 {
		res.Message = "AFL++ 没有产出 fuzzer_stats，可能启动失败：" + firstLine(fout, 500)
		return res
	}

	crashesRaw, _ := s.executorRun(ctx, "find "+shellQuote(instance+"/crashes")+" -maxdepth 1 -type f -name 'id:*' 2>/dev/null | sort | head -"+strconv.Itoa(binFuzzMaxCrash))
	candidates := splitLines(crashesRaw)
	if len(candidates) == 0 {
		res.Status = "clean"
		saved := stats["saved_crashes"]
		if saved == "" {
			saved = "0"
		}
		res.Message = fmt.Sprintf("跑完 %d 秒未观察到崩溃（saved_crashes=%s，%s）。"+
			"能走到哪里取决于种子、字典与执行器架构；这只是崩溃分诊，不是“没有漏洞”的证明。", seconds, saved, coverage)
		return res
	}

	res.Crashes = s.triageBinaryCrashes(ctx, req, containerTarget, candidates)
	saved := stats["saved_crashes"]
	if saved == "" {
		saved = strconv.Itoa(len(candidates))
	}
	if len(res.Crashes) == 0 {
		res.Status = "clean"
		res.Message = fmt.Sprintf("AFL 保存了 %s 个候选，但逐个复现时没有拿到稳定的失败信号；"+
			"可能是超时/环境相关崩溃，或运行环境与登记时不同（%s）。", saved, coverage)
		return res
	}
	res.Status = "ok"
	res.Message = fmt.Sprintf("AFL 保存了 %s 个崩溃样本，按栈回溯去重后展示 %d 个（%s）。"+
		"种子与字典决定能覆盖到哪些解析路径。", saved, len(res.Crashes), coverage)
	return res
}

// stageBinaryTarget puts the target at a stable path inside the executor and
// verifies the digest before anything is executed. The sample mount is already
// visible to the container; a host path is copied in with `docker cp`.
func (s *Server) stageBinaryTarget(ctx context.Context, a *db.Artifact, target, containerPath string) (string, string) {
	if fuzzTargetIsContainerPath(target) {
		if _, err := s.executorRun(ctx, "test -f "+shellQuote(target)); err != nil {
			return "", "执行器里看不到样本路径 " + target + "；请确认它位于 samples/ 挂载目录下。"
		}
		// 样本挂载点是只读的，且文件未必带执行位；复制到工作目录再跑。
		if out, err := s.executorRun(ctx, "cp "+shellQuote(target)+" "+shellQuote(containerPath)); err != nil {
			return "", "无法从样本挂载点复制目标：" + firstLine(out+" "+err.Error(), 300)
		}
	} else {
		host := target
		if !filepath.IsAbs(host) {
			abs, err := filepath.Abs(host)
			if err != nil {
				return "", "无法解析目标路径：" + err.Error()
			}
			host = abs
		}
		st, err := os.Stat(host)
		if err != nil {
			return "", "目标文件不可读：" + err.Error()
		}
		if st.IsDir() {
			return "", "目标是目录，不是可执行文件。"
		}
		if st.Size() > binFuzzMaxTarget {
			return "", fmt.Sprintf("目标超过 %d MiB 上限。", binFuzzMaxTarget>>20)
		}
		if err := s.executor().CopyIn(ctx, host, containerPath); err != nil {
			return "", "复制目标到执行器失败：" + firstLine(err.Error(), 300)
		}
	}

	// 复制后的 digest 必须与登记时一致：probe/登记与本次 fuzz 之间的文件替换
	// 会让「对着 A 的结论」变成「对 B 的输出」。
	hashOut, err := s.executorRun(ctx, "sha256sum "+shellQuote(containerPath))
	if err != nil {
		return "", "无法校验目标摘要：" + err.Error()
	}
	fields := strings.Fields(hashOut)
	if len(fields) == 0 {
		return "", "目标摘要为空。"
	}
	if a.SHA256 == "" {
		return "", "产物没有登记 SHA-256，拒绝在未核对的样本上运行；请重新登记/重探测该产物。"
	}
	if !strings.EqualFold(fields[0], a.SHA256) {
		return "", fmt.Sprintf("目标 SHA-256 与登记值不一致（登记 %s，执行器 %s）；拒绝在未核对的样本上跑 fuzz。",
			shortHash(a.SHA256), shortHash(fields[0]))
	}
	return containerPath, ""
}

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	return h
}

// writeFuzzSeeds materializes base64 seeds so arbitrary bytes survive JSON and
// the shell. Returns the number of seeds written.
func (s *Server) writeFuzzSeeds(ctx context.Context, req *fuzzRequest, dir string) (int, string) {
	type seed struct {
		b64 string
	}
	var seeds []seed
	for _, v := range req.SeedInputs {
		if len(v) > binFuzzMaxSeed {
			return 0, fmt.Sprintf("单个种子超过 %d KiB 上限。", binFuzzMaxSeed>>10)
		}
		seeds = append(seeds, seed{b64: b64(v)})
	}
	for _, v := range req.SeedInputsB64 {
		raw, err := decodeB64(v)
		if err != nil {
			return 0, "seed_inputs_base64 含有非法 base64。"
		}
		if len(raw) > binFuzzMaxSeed {
			return 0, fmt.Sprintf("单个种子超过 %d KiB 上限。", binFuzzMaxSeed>>10)
		}
		seeds = append(seeds, seed{b64: b64(string(raw))})
	}
	if len(seeds) > binFuzzMaxSeeds {
		return 0, fmt.Sprintf("种子最多 %d 个。", binFuzzMaxSeeds)
	}
	if len(seeds) == 0 {
		seeds = append(seeds, seed{b64: b64("A")})
	}
	for i, sd := range seeds {
		path := fmt.Sprintf("%s/seed%03d", dir, i)
		if out, err := s.executorRun(ctx, "printf %s "+shellQuote(sd.b64)+" | base64 -d > "+shellQuote(path)); err != nil {
			return 0, "写入种子失败：" + firstLine(out+" "+err.Error(), 200)
		}
	}
	return len(seeds), ""
}

func (s *Server) writeFuzzDict(ctx context.Context, req *fuzzRequest, path string) (string, string) {
	if len(req.Dictionary) == 0 {
		return "", ""
	}
	if len(req.Dictionary) > binFuzzMaxDict {
		return "", fmt.Sprintf("字典最多 %d 行。", binFuzzMaxDict)
	}
	var lines []string
	for _, line := range req.Dictionary {
		if normalized := normalizeDictLine(line); normalized != "" {
			if len(normalized) > 4096 {
				return "", "字典单行超过 4096 字节。"
			}
			lines = append(lines, normalized)
		}
	}
	if len(lines) == 0 {
		return "", ""
	}
	body := strings.Join(lines, "\n") + "\n"
	if out, err := s.executorRun(ctx, "printf %s "+shellQuote(b64(body))+" | base64 -d > "+shellQuote(path)); err != nil {
		return "", "写入字典失败：" + firstLine(out+" "+err.Error(), 200)
	}
	return path, ""
}

// binaryReproCommand builds one crash-replay invocation. envPrefix must come before
// `timeout`: `timeout N VAR=val cmd` makes timeout exec `VAR=val` (exit 127), so
// the crash would never be reproduced whenever an env var is set.
func binaryReproCommand(target string, argv []string, envPrefix, input string, stdin bool) string {
	var b strings.Builder
	b.WriteString(envPrefix)
	b.WriteString("timeout 10 ")
	b.WriteString(shellQuote(target))
	for _, arg := range argv {
		b.WriteString(" ")
		b.WriteString(shellQuote(arg))
	}
	if stdin {
		b.WriteString(" < ")
		b.WriteString(shellQuote(input))
	} else {
		b.WriteString(" </dev/null")
	}
	b.WriteString(" 2>&1; echo __NEMESIS_EXIT=$?")
	return b.String()
}

// triageBinaryCrashes replays candidates until binFuzzReported distinct crash
// signatures are found. Without coverage feedback AFL stores one file per
// crashing execution, so triage is also the de-duplicator.
func (s *Server) triageBinaryCrashes(ctx context.Context, req *fuzzRequest, target string, candidates []string) []fuzzCrash {
	if len(candidates) == 0 {
		return nil
	}
	args := req.Args
	if len(args) == 0 && !req.Stdin {
		args = []string{"@@"}
	}
	envPrefix := ""
	if len(req.Env) > 0 {
		var b strings.Builder
		if err := writeFuzzEnv(&b, req.Env); err == nil {
			envPrefix = b.String()
		}
	}

	evidenceDir := "/var/crash/fuzz/" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s.executorRun(ctx, "mkdir -p "+shellQuote(evidenceDir))

	seen := map[string]bool{}
	out := []fuzzCrash{}
	for i, candidate := range candidates {
		if i >= binFuzzMaxCrash || len(out) >= binFuzzReported {
			break
		}
		argv := substituteInput(args, candidate)
		runCmd := binaryReproCommand(target, argv, envPrefix, candidate, req.Stdin)
		repro, _ := s.executorRun(ctx, runCmd)
		exit := "-"
		body := repro
		if idx := strings.LastIndex(repro, "__NEMESIS_EXIT="); idx >= 0 {
			body = repro[:idx]
			exit = strings.TrimSpace(repro[idx+len("__NEMESIS_EXIT="):])
		}
		summary := crashSummary(body, exit)
		if summary == "" {
			continue
		}
		// ASan 在 halt_on_error=0 时可能带着报告正常退出；有报告就保留。
		if exit == "0" && !strings.Contains(summary, "Sanitizer") && !strings.Contains(summary, "runtime error") {
			continue
		}

		backtrace := ""
		if !req.Stdin {
			gdbCmd := envPrefix + "timeout 25 gdb -q -nx -batch -ex 'set pagination off' -ex 'set disable-randomization on' " +
				"-ex run -ex 'bt 8' --args " + shellQuote(target)
			for _, arg := range argv {
				gdbCmd += " " + shellQuote(arg)
			}
			gdbCmd += " 2>&1 </dev/null"
			btOut, _ := s.executorRun(ctx, gdbCmd)
			backtrace = filterBacktrace(btOut)
			if summary == "" {
				summary = firstLine(backtrace, 200)
			}
		}

		sig := summary + "|" + crashFrame(backtrace)
		if seen[sig] {
			continue
		}
		seen[sig] = true

		name := filepath.Base(candidate)
		saved := evidenceDir + "/" + fmt.Sprintf("%02d-%s", len(out)+1, strings.ReplaceAll(name, ",", "_"))
		if _, err := s.executorRun(ctx, "cp "+shellQuote(candidate)+" "+shellQuote(saved)+" 2>/dev/null"); err != nil {
			saved = ""
		}
		out = append(out, fuzzCrash{
			Input:     name,
			Summary:   firstLine(summary, 300),
			Backtrace: clipText(backtrace, 1200),
			SavedPath: saved,
		})
	}
	return out
}

// crashSummary picks the line that names the failure; sanitizer output wins over
// a bare disposition line because it says which access was out of bounds.
func crashSummary(body, exit string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.Contains(line, "ERROR: AddressSanitizer"),
			strings.Contains(line, "ERROR: LeakSanitizer"),
			strings.Contains(line, "SUMMARY: AddressSanitizer"),
			strings.Contains(line, "runtime error:"),
			strings.Contains(line, "stack smashing detected"),
			strings.Contains(line, "*** stack smashing"),
			strings.Contains(line, "free(): invalid"),
			strings.Contains(line, "malloc(): invalid"),
			strings.Contains(line, "double free or corruption"):
			return line
		}
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, "Segmentation fault") || strings.Contains(line, "Bus error") ||
			strings.Contains(line, "Aborted") || strings.Contains(line, "Illegal instruction") {
			return line
		}
	}
	switch exit {
	case "134":
		return "SIGABRT (exit 134)"
	case "132":
		return "SIGILL (exit 132)"
	case "135":
		return "SIGBUS (exit 135)"
	case "136":
		return "SIGFPE (exit 136)"
	case "139":
		return "SIGSEGV (exit 139)"
	}
	return ""
}

func filterBacktrace(raw string) string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "#0 "), strings.HasPrefix(line, "#1 "),
			strings.HasPrefix(line, "#2 "), strings.HasPrefix(line, "#3 "),
			strings.HasPrefix(line, "#4 "), strings.HasPrefix(line, "#5 "),
			strings.HasPrefix(line, "#6 "), strings.HasPrefix(line, "#7 "),
			strings.Contains(line, "Program received signal"),
			strings.Contains(line, "ERROR: AddressSanitizer"),
			strings.Contains(line, "SUMMARY: AddressSanitizer"):
			lines = append(lines, line)
		}
	}
	// gdb 的 `#0` 可能来自崩溃后的信号处理帧；只要前 10 行，够归因不求完整。
	if len(lines) > 10 {
		lines = lines[:10]
	}
	return strings.Join(lines, "\n")
}

// crashFrame returns the top frame's function (or owning module when the stack
// is corrupted). Crash de-duplication keys on the fault site, not the whole
// stack: the same bug reached through different callers is still one bug.
func crashFrame(backtrace string) string {
	for _, line := range strings.Split(backtrace, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "#0") {
			continue
		}
		name := line
		if i := strings.Index(line, " in "); i >= 0 {
			name = line[i+4:]
		}
		if j := strings.Index(name, " ("); j > 0 {
			name = name[:j]
		}
		if j := strings.Index(name, "+"); j > 0 {
			name = name[:j]
		}
		name = strings.TrimSpace(name)
		if name == "" || name == "??" {
			if i := strings.Index(line, " from "); i >= 0 {
				return "??@" + filepath.Base(strings.TrimSpace(line[i+6:]))
			}
			return "??@target"
		}
		return name
	}
	return ""
}

func splitLines(raw string) []string {
	out := []string{}
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func clipText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	// 不要把多字节字符切一半；调用方展示的是 gdb/ASan 的 ASCII 输出，这里只是兜底。
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}
