package server

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// =====================================================================
// 内存视图：按地址读原始字节
// =====================================================================
//
// 这是**静态**内存：REA 的 read_bytes 读的是分析引擎（Ghidra/Hopper/IDA）已初始化
// 的内存镜像，含 loader 重定位后的值——不是进程运行时的活内存。两者差别很大：
// 运行时栈/堆要 Linux 的 /proc 回读（macOS 上拿不到），所以面板里如实说明读的是哪一种，
// 不要让用户以为看到的是断点处的栈。
//
// 走 MCP 会话而不是 CLI：CLI 每次都要让 Ghidra 重新导入分析（实测 30 秒起），
// 而会话里只导入一次。这与审计端点用的是同一条路（reaSessionCall）。

// memoryMaxBytes 限制单次读取上限。十六进制视图是给人看的，不是给大文件搬运用的；
// 而且 REA 的返回也要经 JSON 编码，读几 MB 只会把面板卡死。
const memoryMaxBytes = 4096

// memoryAddressRe 只收十六进制地址。REA 的默认地址空间接受小写 0x 前缀；
// 其它地址空间用 <percent-encoded-space>:0x<hex>，所以空格那段也放行。
var memoryAddressRe = regexp.MustCompile(`^(?:[^:]{1,64}:)?0x[0-9a-fA-F]+$`)

type memoryReadResponse struct {
	Address   string `json:"address"`
	Length    int    `json:"length"`
	BytesHex  string `json:"bytes_hex"`
	Complete  bool   `json:"complete"`
	Provider  string `json:"provider,omitempty"`
	Error     string `json:"error,omitempty"`
	ErrorHint string `json:"error_hint,omitempty"`
}

// reverseReadMemory serves one bounded static-memory read at an analysis address.
func (s *Server) reverseReadMemory(w http.ResponseWriter, r *http.Request) {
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
	if _, err := resolveArtifactPath(s.reverseRoot(), a.Path); err != nil {
		writeErr(w, 400, "产物路径已不在允许分析的目录内")
		return
	}

	var req struct {
		Address string `json:"address"`
		Length  int    `json:"length"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	addr := strings.TrimSpace(req.Address)
	if !memoryAddressRe.MatchString(addr) {
		writeErr(w, 400, "地址要写成十六进制，例如 0x100000000")
		return
	}
	n := req.Length
	if n <= 0 {
		n = 256
	}
	if n > memoryMaxBytes {
		n = memoryMaxBytes
	}

	// Ghidra 冷启动导入大产物要几分钟，所以给足预算。
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Minute)
	defer cancel()

	raw, err := s.reaSessionCall(ctx, a.Path, "read_bytes", map[string]any{
		"address": addr, "length": n,
	})
	if err != nil {
		// 引擎/会话类失败不是"空内存"，如实回话并给出下一步，别让面板显示 0 字节。
		writeJSON(w, 200, memoryReadResponse{
			Address: addr, Length: n,
			Error:     err.Error(),
			ErrorHint: "若说会话未就绪，重新登记/重探测该产物可预热；内存读取依赖分析引擎（Ghidra/Hopper/IDA），在「系统 → MCP」里能看到引擎健康状态。",
		})
		return
	}

	var out struct {
		Address   string `json:"address"`
		Requested int    `json:"requested_bytes"`
		Returned  int    `json:"returned_bytes"`
		BytesHex  string `json:"bytes_hex"`
		Complete  bool   `json:"complete"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		writeJSON(w, 200, memoryReadResponse{
			Address: addr, Length: n,
			Error: "REA 返回无法解析：" + firstLine(string(raw), 160),
		})
		return
	}
	writeJSON(w, 200, memoryReadResponse{
		Address:  firstNonEmpty(out.Address, addr),
		Length:   n,
		BytesHex: out.BytesHex,
		// complete=false 表示读到了未映射/未初始化的字节就停了——这是有用的结论
		// （段边界），不能悄悄当成"这就是全部"。
		Complete: out.Complete,
		Provider: "REA 分析引擎（Ghidra/Hopper/IDA）已初始化内存",
	})
}
