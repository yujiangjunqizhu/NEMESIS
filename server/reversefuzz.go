package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// =====================================================================
// Fuzzing：有界模糊测试 + 崩溃归因（实验性 · 仅 binary）
// =====================================================================
//
// 回答的是「这个已知 ELF 在畸形输入下会不会崩」，不是「漏洞证明」：
//
//   1) 把产物本体（不是重写的靶子）送进执行器，AFL++ 直接跑它，
//   2) 以硬上限（时长/内存）变异 stdin/argv，有 QEMU 模式时走覆盖率引导，
//   3) 崩溃输入用 gdb 复现拿栈回溯，并把输入复制到 /var/crash 取证。
//
// source 模式（把一段 libFuzzer 靶子编译后 fuzz）已移除：它既不链接也不运行产物，
// 证明的是重写代码而非样本本身，证据等级明显低于 binary 模式，容易产出误报。
//
// 危险性与 observe_native_calls 同级（fuzzer 会把随机输入喂进目标并执行它），
// 所以工作台入口按 ask 级对待；只在 Linux 执行器里跑，绝不直接跑在平台进程里。
//
// 边界：执行器架构必须与目标一致（aarch64 执行器跑不了 x86_64 ELF）；
// 内存上限 2 GiB；单轮默认 120 秒、上限 10 分钟。

const (
	fuzzMaxDuration   = 10 * time.Minute
	fuzzDefaultRounds = 120 * time.Second
	fuzzMaxMemMB      = 2048
)

type fuzzRequest struct {
	// Mode 目前只支持 binary：AFL++ 直接跑 ELF 本体。source 模式（把一段
	// libFuzzer 靶子源码编译后 fuzz）不链接也不运行产物本身，证明不了样本的
	// 问题，已移除。
	Mode string `json:"mode,omitempty"`
	// Target 是 binary 模式的目标路径；缺省用产物登记的 path。
	Target string `json:"target,omitempty"`
	// Args 是 binary 模式的 argv；@@ 会被替换成输入文件路径。默认 ["@@"]。
	Args []string `json:"args,omitempty"`
	// Stdin=true 时把输入喂给 stdin（argv 里不能有 @@）。
	Stdin bool `json:"stdin,omitempty"`
	// TimeoutMS 是 binary 模式单次执行的超时，默认 1000ms，上限 30000ms。
	TimeoutMS int `json:"timeout_ms,omitempty"`
	// Env 是跑目标时的额外环境变量。
	Env map[string]string `json:"env,omitempty"`
	// SeedInputs 是可选的种子（分析者从产物里提取的格式样本等）。
	SeedInputs []string `json:"seed_inputs,omitempty"`
	// SeedInputsB64 用 base64 携带任意字节的种子。
	SeedInputsB64 []string `json:"seed_inputs_base64,omitempty"`
	Seconds       int      `json:"seconds,omitempty"` // 默认 120，上限 600
	// Dict 是可选的 fuzzer 字典行（token 提示，例如 {"type":"dir","value":"/etc/"}）。
	Dictionary []string `json:"dictionary,omitempty"`
	Note       string   `json:"note,omitempty"`
}

type fuzzResult struct {
	Status  string `json:"status"` // ok(有崩溃) | clean(无崩溃) | error
	Message string `json:"message,omitempty"`
	// Engine 记录实际跑的引擎：afl-qemu / afl-dumb。
	Engine string `json:"engine,omitempty"`
	// Crashes 是崩溃输入的复现摘要：栈回溯首行、崩溃类型。
	Crashes []fuzzCrash `json:"crashes,omitempty"`
	// Stats 是 AFL++ 的 fuzzer_stats 摘要（execs、paths、crashes 等）。
	Stats string `json:"stats,omitempty"`
	Log   string `json:"log,omitempty"`
}

type fuzzCrash struct {
	Input   string `json:"input"`   // 崩溃输入文件名（限长）
	Summary string `json:"summary"` // 崩溃摘要（sanitizer 行，或信号/exit code 回退）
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

// reverseFuzzArtifact runs one bounded fuzzing session against the artifact
// itself (AFL++ over a real ELF) inside the executor.
//
// 有意不持久化为 probe：结果是一次参数化运行的输出，"newest per operation"
// 会让不相关的轮次互相覆盖；结论由分析者决定是否写回。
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
		req.Mode = "binary"
	}
	if req.Mode != "binary" {
		writeErr(w, 400, "source 模式已移除；目前只支持 binary（AFL++ 直接跑 ELF 本体）")
		return
	}
	seconds := clampedFuzzSeconds(req.Seconds)

	// fuzzer 会真的执行样本：给它比 observe 更宽的时限（时长上限 + 准备 + 余量）。
	ctx, cancel := context.WithTimeout(r.Context(), fuzzMaxDuration+2*time.Minute)
	defer cancel()

	res := s.runBinaryFuzzSession(ctx, a, &req, seconds)
	writeJSON(w, 200, res)
}

// executorReachable 判断动态执行环境是否可用（docker 容器 / ssh 主机 / 本机），
// 由 Executor 抽象按配置选择，见 executor.go。
func (s *Server) executorReachable(ctx context.Context) bool {
	return s.executor().Reachable(ctx)
}

// executorRun 在动态执行环境里跑一条 sh 命令，返回合并的 stdout+stderr。
func (s *Server) executorRun(ctx context.Context, cmd string) (string, error) {
	return s.executor().Run(ctx, cmd)
}
