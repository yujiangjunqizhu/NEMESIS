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

// samplesDir is the only directory the workbench will analyze. Restricting to it
// is a security boundary, not a convenience: without it, the web UI would be an
// arbitrary-local-file reader for anything the server process can open.
func samplesDir() string { return filepath.Join(config.BaseDir(), "samples") }

// reaScriptPath mirrors the launcher the MCP seed points at.
func reaScriptPath() string { return filepath.Join(config.BaseDir(), "rea", "scripts", "rea.mjs") }

// resolveSamplePath resolves a caller-supplied path and refuses anything that
// escapes samplesDir. Both the joined and the symlink-resolved form are checked,
// so a symlink inside samples/ cannot be used to reach outside it.
func resolveSamplePath(p string) (string, error) {
	root, err := filepath.Abs(samplesDir())
	if err != nil {
		return "", err
	}
	if p == "" {
		return "", fmt.Errorf("缺少 path")
	}
	abs := p
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, abs)
	}
	abs = filepath.Clean(abs)
	inside := func(candidate string) bool {
		rel, err := filepath.Rel(root, candidate)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if !inside(abs) {
		return "", fmt.Errorf("只允许分析 samples 目录内的产物")
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil && !inside(real) {
		return "", fmt.Errorf("产物经符号链接指向 samples 目录之外")
	}
	return abs, nil
}

// reaEnvelope is the union of REA's success and failure JSON shapes. Success
// carries evidence_id/subject/normalized_result; failure carries code/message/
// remediation and exits non-zero. They are distinguished by which side is filled.
type reaEnvelope struct {
	EvidenceID string `json:"evidence_id"`
	Subject    struct {
		Name         string `json:"name"`
		Digest       struct{ SHA256 string `json:"sha256"` } `json:"digest"`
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

// runREAOp runs one REA CLI operation against a local file and maps the envelope
// onto a probe row. A structured refusal (engine missing, format not applicable)
// is recorded as `unavailable` with its remediation — that is REA answering the
// question, not REA failing. The parsed envelope is returned alongside so callers
// can read the subject (format/architecture) without re-parsing.
//
// label is what lands in the probe row; extra holds positional CLI arguments that
// come after the path (some operations take one, e.g. objdump's operation).
func runREAOp(ctx context.Context, artifactID int64, label, op, path string, extra ...string) (*db.ArtifactProbe, reaEnvelope) {
	p := &db.ArtifactProbe{ArtifactID: artifactID, Operation: label}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	argv := append([]string{reaScriptPath(), op, path}, extra...)
	argv = append(argv, "--json")
	cmd := exec.CommandContext(ctx, "node", argv...)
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

// probePlan picks the operations worth running for a detected format. Running an
// operation that cannot apply (PE resources on a Mach-O) only produces noise, and
// REA is explicit about which formats each operation accepts.
func probePlan(format string) []reaProbe {
	objdump := reaProbe{op: "inspect-with-objdump", label: "inspect-with-objdump section_headers",
		extra: []string{"section_headers"}}
	switch {
	case strings.HasPrefix(format, "mach-o"):
		// Universal/fat containers must be thinned before some ops accept them;
		// list-architectures and inspect-signature both handle fat binaries.
		if format == "mach-o" {
			return []reaProbe{
				{op: "inspect-signature", label: "inspect-signature"},
				{op: "inspect-go-binary", label: "inspect-go-binary"},
				// 对非 Rust 也给出 bits / byte order，是 list-architectures 不给的身份信息。
				{op: "inspect-rust-binary", label: "inspect-rust-binary"},
				objdump,
			}
		}
		return []reaProbe{
			{op: "inspect-signature", label: "inspect-signature"},
			objdump,
		}
	case strings.HasPrefix(format, "pe"):
		return []reaProbe{
			{op: "inspect-pe-resources", label: "inspect-pe-resources"},
			{op: "inspect-managed-artifact", label: "inspect-managed-artifact"},
			objdump,
		}
	default: // elf, wasm, 未知格式
		return []reaProbe{
			{op: "inspect-binary-layout", label: "inspect-binary-layout"},
			{op: "inspect-go-binary", label: "inspect-go-binary"},
			{op: "inspect-rust-binary", label: "inspect-rust-binary"},
			objdump,
		}
	}
}

// runArtifactProbes runs the identity probe first (it is the only source of the
// format), records it, then runs the format-appropriate set.
func (s *Server) runArtifactProbes(ctx context.Context, a *db.Artifact) error {
	ident, env := runREAOp(ctx, a.ID, "list-architectures", "list-architectures", a.Path)
	if err := s.m.pg.SaveArtifactProbe(ident); err != nil {
		return err
	}
	if err := s.m.pg.SetArtifactIdentity(a.ID, env.Subject.Format, env.Subject.Architecture); err != nil {
		return err
	}
	for _, pr := range probePlan(env.Subject.Format) {
		got, _ := runREAOp(ctx, a.ID, pr.label, pr.op, a.Path, pr.extra...)
		if err := s.m.pg.SaveArtifactProbe(got); err != nil {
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

// reverseListSamples lists the files the workbench is allowed to analyze.
func (s *Server) reverseListSamples(w http.ResponseWriter, r *http.Request) {
	dir := samplesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		// A missing samples/ is not an error — it just means nothing is dropped yet.
		writeJSON(w, 200, map[string]any{"dir": dir, "files": []any{}})
		return
	}
	files := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, map[string]any{
			"name":       e.Name(),
			"path":       filepath.Join(dir, e.Name()),
			"size_bytes": info.Size(),
		})
	}
	writeJSON(w, 200, map[string]any{"dir": dir, "files": files})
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
	abs, err := resolveSamplePath(req.Path)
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
	writeJSON(w, 200, map[string]any{"artifacts": items})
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
	if _, err := resolveSamplePath(a.Path); err != nil {
		writeErr(w, 400, "产物路径不再位于 samples 目录内")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.runArtifactProbes(ctx, a); err != nil {
		writeErr(w, 500, "探测失败："+err.Error())
		return
	}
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
