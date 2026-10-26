package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 产物版本对比
// =====================================================================
//
// 逆向里最常见的入口之一：同一个软件的两个版本，哪变了。REA 的 compare 系列吃的是
// Evidence bundle（面向它自己的会话），对"两个本地二进制"不合适；而
// inspect-with-objdump 有意只返回原始文本（REA 保留 raw output 作为 Evidence，不解析）。
// 所以在平台侧做结构对比：解析两侧的分节表再 diff。

// objSection is one row of objdump's section table.
type objSection struct {
	Name string `json:"name"`
	Size uint64 `json:"size"`
	VMA  uint64 `json:"vma"`
	// Type is Mach-O's TEXT/DATA/BSS column. ELF prints LMA there instead, so it
	// is only filled when the column reads as a bare mnemonic; the diff ignores it.
	Type string `json:"type,omitempty"`
}

// parseObjdumpSections reads the section table out of `objdump`'s text output.
// Mach-O prints "Idx Name Size VMA Type" and ELF prints
// "Idx Name Size VMA LMA File-off Algn", so the first four columns are shared and
// a lenient whitespace parse covers both. Anything that does not look like a row
// is skipped rather than guessed at.
func parseObjdumpSections(stdout string) []objSection {
	var out []objSection
	for _, line := range strings.Split(stdout, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 4 {
			continue
		}
		if _, err := strconv.Atoi(f[0]); err != nil {
			continue // header / prose
		}
		size, err1 := strconv.ParseUint(f[2], 16, 64)
		vma, err2 := strconv.ParseUint(f[3], 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, objSection{Name: f[1], Size: size, VMA: vma, Type: sectionType(f)})
	}
	return out
}

// sectionType picks the fifth column when it reads as a bare mnemonic. Mach-O
// puts TEXT/DATA/BSS there; ELF puts the load address, which is hex and so
// deliberately does not match — better empty than a wrong label.
func sectionType(fields []string) string {
	if len(fields) < 5 {
		return ""
	}
	for _, r := range fields[4] {
		if r < 'A' || r > 'Z' {
			return ""
		}
	}
	return fields[4]
}

type sectionChange struct {
	Name      string `json:"name"`
	LeftSize  uint64 `json:"left_size,omitempty"`
	RightSize uint64 `json:"right_size,omitempty"`
	LeftVMA   uint64 `json:"left_vma,omitempty"`
	RightVMA  uint64 `json:"right_vma,omitempty"`
	SizeDelta int64  `json:"size_delta"`
}

type artifactRef struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	SHA256       string `json:"sha256"`
	SizeBytes    int64  `json:"size_bytes"`
	Format       string `json:"format,omitempty"`
	Architecture string `json:"architecture,omitempty"`
}

func toRef(a *db.Artifact) artifactRef {
	return artifactRef{ID: a.ID, Name: a.Name, SHA256: a.SHA256, SizeBytes: a.SizeBytes,
		Format: a.Format, Architecture: a.Architecture}
}

// sectionTable runs the objdump probe on one artifact and returns its sections.
// It reuses the cached probe when one exists and parses, so comparing does not
// re-spawn objdump for every pair the user clicks.
func (s *Server) sectionTable(ctx context.Context, a *db.Artifact) ([]objSection, string) {
	probes, err := s.m.pg.ListArtifactProbes(a.ID)
	if err != nil {
		return nil, err.Error()
	}
	for _, p := range probes {
		if !strings.HasPrefix(p.Operation, "inspect-with-objdump") {
			continue
		}
		if p.Status != "ok" {
			return nil, firstNonEmpty(p.Message, p.Remediation, "objdump 不可用")
		}
		var payload struct {
			Stdout string `json:"stdout"`
		}
		if err := json.Unmarshal(p.Payload, &payload); err != nil {
			return nil, "无法解析已缓存的探测结果"
		}
		secs := parseObjdumpSections(payload.Stdout)
		if len(secs) == 0 {
			return nil, "objdump 输出里没有可解析的分节表"
		}
		return secs, ""
	}
	// Nothing cached: run it now so a fresh artifact can still be compared.
	pr, env := s.runREAOp(ctx, a.ID, "inspect-with-objdump section_headers", "inspect-with-objdump", a.Path, "section_headers")
	_ = s.m.pg.SaveArtifactProbe(pr)
	if pr.Status != "ok" {
		return nil, firstNonEmpty(pr.Message, pr.Remediation, "objdump 不可用")
	}
	var payload struct {
		Stdout string `json:"stdout"`
	}
	if err := json.Unmarshal(env.NormalizedResult, &payload); err != nil {
		return nil, "无法解析探测结果"
	}
	secs := parseObjdumpSections(payload.Stdout)
	if len(secs) == 0 {
		return nil, "objdump 输出里没有可解析的分节表"
	}
	return secs, ""
}

// diffSections pairs sections by name. Names repeat in real binaries (our own
// build has five __rodata-ish rows), so occurrences are matched in order and any
// surplus on one side is reported as added/removed rather than mis-paired.
func diffSections(left, right []objSection) (added, removed, changed []sectionChange, unchanged int) {
	// 命名返回值的切片默认是 nil，没有差异时会被 JSON 编码成 null，前端 `.length` 直接崩
	// （两个版本分节表完全相同时必然触发）。这里的"没有差异"是正常结果，不该变成 null。
	added, removed, changed = []sectionChange{}, []sectionChange{}, []sectionChange{}
	group := func(in []objSection) (map[string][]objSection, []string) {
		m := map[string][]objSection{}
		var order []string
		for _, s := range in {
			if _, ok := m[s.Name]; !ok {
				order = append(order, s.Name)
			}
			m[s.Name] = append(m[s.Name], s)
		}
		return m, order
	}
	lm, lo := group(left)
	rm, ro := group(right)
	seen := map[string]bool{}
	for _, name := range append(append([]string{}, lo...), ro...) {
		if seen[name] {
			continue
		}
		seen[name] = true
		l, r := lm[name], rm[name]
		n := len(l)
		if len(r) < n {
			n = len(r)
		}
		for i := 0; i < n; i++ {
			if l[i].Size == r[i].Size && l[i].VMA == r[i].VMA {
				unchanged++
				continue
			}
			changed = append(changed, sectionChange{
				Name: name, LeftSize: l[i].Size, RightSize: r[i].Size,
				LeftVMA: l[i].VMA, RightVMA: r[i].VMA,
				SizeDelta: int64(r[i].Size) - int64(l[i].Size),
			})
		}
		for i := n; i < len(l); i++ {
			removed = append(removed, sectionChange{Name: name, LeftSize: l[i].Size, LeftVMA: l[i].VMA})
		}
		for i := n; i < len(r); i++ {
			added = append(added, sectionChange{Name: name, RightSize: r[i].Size, RightVMA: r[i].VMA})
		}
	}
	sort.Slice(changed, func(i, j int) bool { return abs64(changed[i].SizeDelta) > abs64(changed[j].SizeDelta) })
	return added, removed, changed, unchanged
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// reverseCompareArtifacts diffs two registered artifacts. Query: ?left=<id>&right=<id>.
func (s *Server) reverseCompareArtifacts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	lid, err1 := strconv.ParseInt(q.Get("left"), 10, 64)
	rid, err2 := strconv.ParseInt(q.Get("right"), 10, 64)
	if err1 != nil || err2 != nil {
		writeErr(w, 400, "需要 left 与 right 两个产物 id")
		return
	}
	if lid == rid {
		writeErr(w, 400, "选了两个相同的产物")
		return
	}
	left, err := pg.GetArtifact(lid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	right, err := pg.GetArtifact(rid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if left == nil || right == nil {
		writeErr(w, 404, "产物不存在")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	ls, lerr := s.sectionTable(ctx, left)
	rs, rerr := s.sectionTable(ctx, right)
	lf, lfErr := s.functionTable(left)
	rf, rfErr := s.functionTable(right)

	resp := map[string]any{
		"left":        toRef(left),
		"right":       toRef(right),
		"same_digest": left.SHA256 == right.SHA256,
		"size_delta":  right.SizeBytes - left.SizeBytes,
		"left_error":  lerr,
		"right_error": rerr,
		// 格式或架构不同就不是"同一软件的两个版本"，逐项 diff 会误导——显式标出来。
		"format_mismatch": left.Format != right.Format || left.Architecture != right.Architecture,
	}
	if lfErr == "" && rfErr == "" {
		added, removed, changed, unchanged := diffFunctions(lf, rf)
		truncated := len(added) >= funcDiffLimit || len(removed) >= funcDiffLimit || len(changed) >= funcDiffLimit
		resp["functions"] = funcDiffPayload{
			Added: added, Removed: removed, Changed: changed,
			UnchangedCount: unchanged, Truncated: truncated,
		}
	} else {
		resp["functions_error"] = firstNonEmpty(lfErr, rfErr, "函数级对比不可用")
	}
	if lerr != "" || rerr != "" {
		writeJSON(w, 200, resp)
		return
	}
	added, removed, changed, unchanged := diffSections(ls, rs)
	resp["sections"] = map[string]any{
		"added":           added,
		"removed":         removed,
		"changed":         changed,
		"unchanged_count": unchanged,
	}
	writeJSON(w, 200, resp)
}
