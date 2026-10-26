package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// Harness 生成：从二进制符号到 libFuzzer 靶子骨架
// =====================================================================
//
// 纯二进制 fuzz 不需要源码，但没有覆盖率；source 模式又要求先写
// LLVMFuzzerTestOneInput。这里补上中间那一步：选一个导出函数，平台按常见的
// 三种入参形态生成可直接编译的骨架——
//
//   bytes    fn(const uint8_t *data, size_t size)
//   cstring  fn(const char *str)          // 输入复制成 NUL 结尾
//   file     fn(const char *path)         // 输入写入临时文件
//   none     fn()
//
// 这是模板，不是类型推断：平台不知道目标真实签名，生成的是"最可能"的调用，
// 需要分析者按头文件/反编译结果改参数类型。报告里必须把这点写清楚。

var harnessFunctionName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type harnessRequest struct {
	Function string `json:"function"`
	Mode     string `json:"mode,omitempty"`
}

type harnessReply struct {
	Function string `json:"function"`
	Mode     string `json:"mode"`
	Language string `json:"language"`
	Code     string `json:"code"`
	Found    bool   `json:"found"`
	Warning  string `json:"warning,omitempty"`
}

func (s *Server) reverseGenerateHarness(w http.ResponseWriter, r *http.Request) {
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
	var req harnessRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	req.Function = strings.TrimSpace(req.Function)
	if !harnessFunctionName.MatchString(req.Function) {
		writeErr(w, 400, "function 必须是 C 标识符（字母/数字/下划线，且不以数字开头）")
		return
	}
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if req.Mode == "" {
		req.Mode = "bytes"
	}
	code, mode, err := generateHarness(req.Function, req.Mode, a.Name)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	reply := harnessReply{Function: req.Function, Mode: mode, Language: "c", Code: code}
	found, symErr := s.artifactHasSymbol(a, req.Function)
	switch {
	case symErr != "":
		reply.Warning = "符号表不可用（" + symErr + "）；请确认函数名确实存在于目标中。"
	case found:
		reply.Found = true
	default:
		reply.Warning = fmt.Sprintf("符号表里没有 %s；可能是 stripped、内联或被 C++ 修饰。生成的是调用骨架，编译前请核对。", req.Function)
	}
	writeJSON(w, 200, reply)
}

// artifactHasSymbol checks the cached symbol probe first (it exists for every
// registered artifact); functionTable is the fallback for installs that only
// kept a disassembly probe.
func (s *Server) artifactHasSymbol(a *db.Artifact, name string) (bool, string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false, "数据库不可用"
	}
	probes, err := s.m.pg.ListArtifactProbes(a.ID)
	if err != nil {
		return false, err.Error()
	}
	pattern := regexp.MustCompile(`(?m)(?:^|[^A-Za-z0-9_])` + regexp.QuoteMeta(name) + `(?:[^A-Za-z0-9_]|$)`)
	for _, p := range probes {
		switch p.Operation {
		case "inspect-with-objdump symbols":
			if p.Status != "ok" {
				return false, firstNonEmpty(p.Message, p.Remediation, "符号探测不可用")
			}
			var payload struct {
				Stdout string `json:"stdout"`
			}
			if err := json.Unmarshal(p.Payload, &payload); err != nil {
				return false, "无法解析符号探测结果"
			}
			return pattern.MatchString(payload.Stdout), ""
		}
	}
	if fns, ferr := s.functionTable(a); ferr == "" {
		_, ok := fns[name]
		return ok, ""
	}
	return false, "还没有符号或反汇编探测结果，请先重新探测"
}

func generateHarness(function, mode, artifactName string) (string, string, error) {
	if !harnessFunctionName.MatchString(function) {
		return "", "", fmt.Errorf("function 必须是 C 标识符")
	}
	if mode == "" {
		mode = "bytes"
	}
	name := strings.TrimSpace(artifactName)
	if name == "" {
		name = "artifact"
	}
	// 只用于注释，仍去掉换行避免破坏生成的源码结构。
	name = strings.NewReplacer("\n", " ", "\r", " ").Replace(name)

	header := fmt.Sprintf(`// NEMESIS auto-generated libFuzzer harness
// artifact: %s
// function: %s
// mode:     %s
//
// 这是按常见入参形态生成的模板，不是类型推断。编译前请按头文件/反编译结果
// 修改 extern 声明的返回类型与参数类型；否则可能在错误的 ABI 上跑。
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

`, name, function, mode)

	switch mode {
	case "bytes":
		return header + fmt.Sprintf(`// 假设目标接受 (buffer, length)。若真实签名是 (const char *)，改用 mode=cstring。
extern int %s(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL || size == 0) return 0;
    (void)%s(data, size);
    return 0;
}
`, function, function), mode, nil

	case "cstring":
		return header + fmt.Sprintf(`// 假设目标接受 NUL 结尾字符串。长度上限由 fuzzer 的 -max_len 控制。
extern int %s(const char *str);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL) return 0;
    char *buf = (char *)malloc(size + 1);
    if (buf == NULL) return 0;
    if (size > 0) memcpy(buf, data, size);
    buf[size] = '\0';
    (void)%s(buf);
    free(buf);
    return 0;
}
`, function, function), mode, nil

	case "file":
		return header + fmt.Sprintf(`// 假设目标接受文件路径。输入先写入临时文件，调用后删除。
extern int %s(const char *path);

static int nemesis_write_temp(const uint8_t *data, size_t size, char *path, size_t cap) {
    const char *dir = getenv("TMPDIR");
    if (dir == NULL || dir[0] == '\0') dir = "/tmp";
    if (snprintf(path, cap, "%%s/nemesis-harness-XXXXXX", dir) >= (int)cap) return -1;
    int fd = mkstemp(path);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n <= 0) { close(fd); unlink(path); return -1; }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char path[512];
    if (nemesis_write_temp(data, size, path, sizeof(path)) != 0) return 0;
    (void)%s(path);
    unlink(path);
    return 0;
}
`, function, function), mode, nil

	case "none":
		return header + fmt.Sprintf(`// 假设目标不需要输入；fuzzer 只负责多次调用（适合解析全局状态/初始化路径）。
extern int %s(void);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data;
    (void)size;
    (void)%s();
    return 0;
}
`, function, function), mode, nil

	default:
		return "", "", fmt.Errorf("mode 只支持 bytes / cstring / file / none")
	}
}
