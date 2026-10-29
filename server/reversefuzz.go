package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// Fuzzing：有界模糊测试 + 崩溃归因
// =====================================================================
//
// 漏洞挖掘的「证实」一层目前是空的：静态审计能列出可疑调用点（/audit），但没有
// 回答「这个 bug 能不能触发」的手段。这里补执行→崩溃→归因的闭环：
//
//   1) 平台把 fuzzer 目标（智能体可提供的源码/构建脚本）送进执行器容器，
//   2) 以硬上限（时长/次数/内存）跑 libFuzzer 或 AFL++，
//   3) 崩溃输入落盘，gdb 复现拿栈回溯，
//   4) 全过程作为一次 probe（operation="fuzz-run"）落库，面板照常显示。
//
// 危险性与 observe_native_calls 同级（fuzzer 会把随机输入喂进被测代码并执行它），
// 所以同样设为 ask 级审批；且只在 Linux 执行器容器里跑，绝不直接跑在平台进程里。
//
// 边界（第一版刻意收窄）：目标必须自带构建脚本；平台不替智能体写被测代码；
// 内存上限 2 GiB；单轮默认 120 秒、上限 10 分钟。

const (
	fuzzMaxDuration   = 10 * time.Minute
	fuzzDefaultRounds = 120 * time.Second
	fuzzMaxMemMB      = 2048
)

type fuzzRequest struct {
	// Mode 选择被测对象：source（默认，libFuzzer 源码靶子）或 binary
	// （AFL++ -n 直接跑 ELF 本体，无覆盖率反馈）。
	Mode string `json:"mode,omitempty"`
	// Source 是被测目标的 C/C++ 源码（含 libFuzzer 入口 LLVMFuzzerTestOneInput）。
	// 平台不写代码——智能体从对产物的理解里生成。
	Source string `json:"source"`
	// Target 是 binary 模式的目标路径；缺省用产物登记的 path。
	Target string `json:"target,omitempty"`
	// Args 是 binary 模式的 argv；@@ 会被替换成输入文件路径。默认 ["@@"]。
	Args []string `json:"args,omitempty"`
	// Stdin=true 时把输入喂给 stdin（argv 里不能有 @@）。
	Stdin bool `json:"stdin,omitempty"`
	// TimeoutMS 是 binary 模式单次执行的超时，默认 1000ms，上限 30000ms。
	TimeoutMS int `json:"timeout_ms,omitempty"`
	// Env 是跑目标时的额外环境变量（如 ASAN_OPTIONS）。
	Env map[string]string `json:"env,omitempty"`
	// SeedInputs 是可选的种子（智能体从产物里提取的格式样本等）。
	SeedInputs []string `json:"seed_inputs,omitempty"`
	// SeedInputsB64 用 base64 携带任意字节的种子。
	SeedInputsB64 []string `json:"seed_inputs_base64,omitempty"`
	// Engine 目前只支持 "libfuzzer"（source 模式）。
	Engine  string `json:"engine,omitempty"`
	Seconds int    `json:"seconds,omitempty"` // 默认 120，上限 600
	// Dict 是可选的 fuzzer 字典行（token 提示，例如 {"type":"dir","value":"/etc/"}）。
	Dictionary []string `json:"dictionary,omitempty"`
	Note       string   `json:"note,omitempty"`
}

type fuzzResult struct {
	Status  string `json:"status"` // ok(有崩溃) | clean(无崩溃) | error
	Message string `json:"message,omitempty"`
	// Engine 记录实际跑的引擎：libfuzzer / afl-qemu / afl-dumb。
	Engine string `json:"engine,omitempty"`
	// Crashes 是崩溃输入的复现摘要：栈回溯首行、崩溃类型。
	Crashes []fuzzCrash `json:"crashes,omitempty"`
	// Stats 是 libFuzzer 的末次统计（execs、coverage 等），照原文带出。
	Stats string `json:"stats,omitempty"`
	Log   string `json:"log,omitempty"`
}

type fuzzCrash struct {
	Input   string `json:"input"`   // 崩溃输入的十六进制摘要（限长）
	Summary string `json:"summary"` // sanitizer 报告的 ERROR 头两行
	// Backtrace 是 gdb 复现出的调用栈（若有）。
	Backtrace string `json:"backtrace,omitempty"`
	// SavedPath 是二进制模式里复制到 /var/crash 的取证路径（容器内）。
	SavedPath string `json:"saved_path,omitempty"`
}

// clampedFuzzSeconds 把请求的时长夹进边界。
func clampedFuzzSeconds(v int) int {
	if v <= 0 {
		return int(fuzzDefaultRounds.Seconds())
	}
	if v > int(fuzzMaxDuration.Seconds()) {
		return int(fuzzMaxDuration.Seconds())
	}
	return v
}

// reverseFuzzArtifact runs one bounded fuzzing session against generated target
// code inside the Linux executor container.
//
// 有意不持久化为 probe：与 observe 一样是参数化运行（每次源码不同），
// "newest per operation" 会把不相关的轮次互相覆盖。结果直接回给对话，
// 由智能体归因后写回知识图谱。
func (s *Server) reverseFuzzArtifact(w http.ResponseWriter, r *http.Request) {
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

	var req fuzzRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if req.Mode == "" {
		req.Mode = "source"
	}
	if req.Mode != "source" && req.Mode != "binary" {
		writeErr(w, 400, "mode 只支持 source 或 binary")
		return
	}
	if req.Mode == "source" {
		if strings.TrimSpace(req.Source) == "" {
			writeErr(w, 400, "缺少被测目标源码（source）")
			return
		}
		if !strings.Contains(req.Source, "LLVMFuzzerTestOneInput") {
			writeErr(w, 400, "源码必须包含 libFuzzer 入口 LLVMFuzzerTestOneInput")
			return
		}
		req.Engine = strings.TrimSpace(req.Engine)
		if req.Engine == "" {
			req.Engine = "libfuzzer"
		}
		if req.Engine != "libfuzzer" {
			writeErr(w, 400, "source 模式暂只支持 engine=libfuzzer")
			return
		}
	}
	seconds := clampedFuzzSeconds(req.Seconds)

	// fuzzer 会真的执行生成代码：给它比 observe 更宽的时限（时长上限 + 编译 + 余量）。
	ctx, cancel := context.WithTimeout(r.Context(), fuzzMaxDuration+2*time.Minute)
	defer cancel()

	var res *fuzzResult
	if req.Mode == "binary" {
		res = s.runBinaryFuzzSession(ctx, a, &req, seconds)
	} else {
		res = s.runFuzzSession(ctx, a, &req, seconds)
	}
	writeJSON(w, 200, res)
}

// runFuzzSession runs one bounded fuzz session in the Linux executor container.
//
// 实测打通的链（docker exec 是第一版；ssh stdio 路由见 docker-compose.executor.yml）：
//
//	clang -g -O1 -fsanitize=fuzzer,address -fno-omit-frame-pointer → libFuzzer
//	-max_total_time=<s> -artifact_prefix=… → ASan 崩溃 → gdb 复现拿行号级栈。
//
// 教训（demo 实测）：目标源码必须有「落地」的数据流——-O1 会把返回值无人使用的
// 函数整个消除（objdump 里 LLVMFuzzerTestOneInput 只剩 5 条指令），fuzzer 永远
// 打不中。平台不修智能体的代码，但把这条写进编译失败的提示里。
func (s *Server) runFuzzSession(ctx context.Context, a *db.Artifact, req *fuzzRequest, seconds int) *fuzzResult {
	res := &fuzzResult{Status: "error", Engine: "libfuzzer"}

	if !s.executorReachable(ctx) {
		res.Message = "Linux 执行器不可用。fuzzing 只在执行器容器里跑（GDB/Rizin 调试会话同为 Linux 专属），" +
			"启动方式见 docker-compose.executor.yml 头部注释。"
		return res
	}

	// 编译：frame pointer 保留，gdb 栈才有行号。
	src := req.Source
	if len(src) > 1<<20 {
		src = src[:1<<20]
	}
	// 源码经 base64 送入，不用 heredoc 拼接。
	//
	// 原来是 `cat > fz_target.c <<'哨兵'` + 源码 + 哨兵：源码里只要出现一行恰好等于
	// 那个哨兵串，heredoc 就提前闭合，其后的内容会被当 shell 命令执行。而源码是智能体
	// 依据（可能恶意的）样本生成的，属于不可信输入进了 sink。base64 只含
	// [A-Za-z0-9+/=]，拼进命令行没有转义问题，从根上消掉这个注入面。
	compile := "cd /tmp && printf %s '" + base64.StdEncoding.EncodeToString([]byte(src)) +
		"' | base64 -d > fz_target.c && " +
		"clang -g -O1 -fsanitize=fuzzer,address -fno-omit-frame-pointer fz_target.c -o fz_target 2>&1"
	cout, err := s.executorRun(ctx, compile)
	// clang 编译失败会以非零退出码回来，但那是**正常的失败路径**——输出里有具体
	// 报错，要转成"编译失败"消息而不是笼统的"执行失败"（实测踩过：编译错误被
	// 当成执行失败，真实原因被吞掉）。
	if err != nil && !strings.Contains(cout, "error") && strings.TrimSpace(cout) == "" {
		res.Message = "执行器命令失败：" + err.Error()
		return res
	}
	if strings.Contains(cout, "error:") {
		res.Message = "被测目标编译失败。源码必须含 LLVMFuzzerTestOneInput 入口，且数据流要真正落地" +
			"（返回值无人使用的函数在 -O1 下会被整个消除，fuzzer 打不中）。\n" +
			firstLine(cout, 600)
		return res
	}

	// 种子与字典：智能体从样本里提取的格式样本能显著缩短打到解析路径的时间。
	if out, err := s.executorRun(ctx, "rm -rf /tmp/fz_art /tmp/fz_corpus && mkdir -p /tmp/fz_art /tmp/fz_corpus"); err != nil && strings.TrimSpace(out) == "" {
		res.Message = "无法准备 fuzz 工作目录：" + err.Error()
		return res
	}
	if _, msg := s.writeFuzzSeeds(ctx, req, "/tmp/fz_corpus"); msg != "" {
		res.Message = msg
		return res
	}
	dictPath, msg := s.writeFuzzDict(ctx, req, "/tmp/fz_dict.txt")
	if msg != "" {
		res.Message = msg
		return res
	}
	dictArg := ""
	if dictPath != "" {
		dictArg = " -dict=" + dictPath
	}

	// 有界 fuzz：timeout 比声明时长多 15 秒余量，防 libFuzzer 收尾被砍。
	fcmd := fmt.Sprintf(
		"cd /tmp && timeout %d ./fz_target -max_total_time=%d -artifact_prefix=/tmp/fz_art/ -rss_limit_mb=%d%s /tmp/fz_corpus 2>&1",
		seconds+15, seconds, fuzzMaxMemMB, dictArg)
	fout, ferr := s.executorRun(ctx, fcmd)
	// libFuzzer 找到崩溃时会以非零退出（timeout 也会转述它）——那不是失败，
	// 是发现。真正的失败是命令起不来（输出为空且有 err）。
	if ferr != nil && strings.TrimSpace(fout) == "" {
		res.Message = "fuzzing 执行失败：" + ferr.Error()
		return res
	}
	res.Log = firstLine(fout, 2000)

	// 收崩溃产物并逐个 gdb 复现归因（最多 5 个：归因成本高）。
	list, _ := s.executorRun(ctx, "ls /tmp/fz_art/crash-* 2>/dev/null")
	var crashes []string
	for _, line := range strings.Split(strings.TrimSpace(list), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "/tmp/fz_art/crash-") {
			crashes = append(crashes, strings.TrimSpace(line))
		}
	}
	if len(crashes) == 0 {
		res.Status = "clean"
		res.Message = fmt.Sprintf("跑完 %d 秒无崩溃（不代表没有 bug：覆盖率受种子与输入语法影响）。", seconds)
		if i := strings.LastIndex(fout, "Done "); i >= 0 {
			res.Stats = firstLine(fout[i:], 200)
		}
		return res
	}
	res.Status = "ok"
	for i, c := range crashes {
		if i >= 5 {
			break
		}
		cr := fuzzCrash{Input: firstLine(strings.TrimPrefix(c, "/tmp/fz_art/"), 80)}
		bout, _ := s.executorRun(ctx, fuzzGDBCommand(c))
		{
			for _, ln := range strings.Split(bout, "\n") {
				if strings.Contains(ln, "ERROR: AddressSanitizer") ||
					strings.Contains(ln, "SUMMARY: AddressSanitizer") ||
					strings.Contains(ln, "#0 ") || strings.Contains(ln, "#1 ") || strings.Contains(ln, "#2 ") {
					cr.Backtrace += ln + "\n"
				}
			}
		}
		cr.Summary = firstLine(cr.Backtrace, 300)
		res.Crashes = append(res.Crashes, cr)
	}
	res.Message = fmt.Sprintf("发现 %d 个崩溃输入；前 %d 个已归因。", len(crashes), len(res.Crashes))
	return res
}

// fuzzGDBCommand 拼出崩溃复现命令。crashPath 来自被 fuzz 的目标自己在
// /tmp/fz_art 里造的文件名，属于不可信输入，必须按 shell 规则引用。注意 Go 的
// %q 不是 shell 引用：双引号里的 $(...) 和反引号照样会被 sh 执行。
func fuzzGDBCommand(crashPath string) string {
	return "gdb -batch -ex run -ex bt --args /tmp/fz_target " + shellQuote(crashPath) + " 2>&1"
}

// executorReachable 判断执行器容器是否在跑。第一版直接查 docker；ssh stdio 路由
// 接好后改为 ssh 探活（与 REA 的远程执行器同一拓扑）。
func (s *Server) executorReachable(ctx context.Context) bool {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, "docker", "ps",
		"--filter", "name=nemesis-executor", "--format", "{{.Names}}").Output()
	return err == nil && strings.TrimSpace(string(out)) != ""
}

// executorRun 在执行器容器里跑一条 sh 命令，返回合并的 stdout+stderr。
// docker 不在 PATH（后端由 launchd/图形会话拉起时常见）时，报错要能看懂。
func (s *Server) executorRun(ctx context.Context, cmd string) (string, error) {
	c, cancel := context.WithTimeout(ctx, fuzzMaxDuration+2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(c, "docker", "exec", "nemesis-executor", "sh", "-c", cmd).CombinedOutput()
	if err != nil {
		if strings.Contains(err.Error(), "executable file not found") {
			return string(out), fmt.Errorf("docker 命令不存在（后端进程的 PATH 里没有 docker）；请从带 docker 的 shell 启动后端")
		}
	}
	return string(out), err
}
