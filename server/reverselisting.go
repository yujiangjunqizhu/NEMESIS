package server

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 逆向工作台：把 REA 的原始输出解析成可浏览的列表
// =====================================================================
//
// REA 有意只保留 objdump 的原始文本、不做结构化（它的契约里写明 "the raw output
// is authoritative and REA does not claim a stable normalized format"）。平台侧要
// 做表格和列表就得自己解析，所以这里和 reversecompare.go 用同一套态度：宽松匹配、
// 认不出来就跳过，绝不猜。

// objSymbol is one row of objdump's symbol table.
type objSymbol struct {
	Address string `json:"address"`
	Kind    string `json:"kind"`
	Section string `json:"section"`
	Name    string `json:"name"`
}

// parseObjdumpSymbols reads objdump -t output. The columns are not fixed width
// (the flag letters shift left when the symbol is global), so this is a token
// parse: the address is the first token, the name is the last, and the section is
// whichever token looks like one. Everything between is kept as the kind.
func parseObjdumpSymbols(stdout string) []objSymbol {
	var out []objSymbol
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasSuffix(line, ":") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if _, err := strconv.ParseUint(f[0], 16, 64); err != nil {
			continue // SYMBOL TABLE 表头、file format 行
		}
		sym := objSymbol{Address: f[0], Name: f[len(f)-1]}
		var kind []string
		for _, tok := range f[1 : len(f)-1] {
			if sym.Section == "" && isSymbolSection(tok) {
				sym.Section = tok
				continue
			}
			// ELF puts a hex size column between the flags and the section; it is
			// not a kind letter, and folding it into Kind just makes noise.
			if isHexWord(tok) {
				continue
			}
			kind = append(kind, tok)
		}
		sym.Kind = strings.Join(kind, " ")
		out = append(out, sym)
	}
	return out
}

// isSymbolSection matches objdump's section column: Mach-O prints __TEXT,__text
// (segment,section), ELF prints a dot-name, and the undefined/common pseudo
// sections are *UND* / *ABS* / *COM*.
func isSymbolSection(tok string) bool {
	if strings.Contains(tok, ",") || strings.HasPrefix(tok, ".") {
		return true
	}
	return len(tok) >= 3 && strings.HasPrefix(tok, "*") && strings.HasSuffix(tok, "*")
}

// isHexWord reports whether tok is a hex number long enough to be an address or a
// size (>= 8 digits). Flag letters ("g", "F", "l") are far shorter, so this only
// catches the numeric columns.
func isHexWord(tok string) bool {
	if len(tok) < 8 {
		return false
	}
	_, err := strconv.ParseUint(tok, 16, 64)
	return err == nil
}

// asmRow is one line of a disassembly listing. Kind lets the UI style section
// banners and function labels differently from instructions.
type asmRow struct {
	Line     int    `json:"line"`
	Kind     string `json:"kind"` // section | func | insn | note
	Address  string `json:"address,omitempty"`
	Bytes    string `json:"bytes,omitempty"`
	Mnemonic string `json:"mnemonic,omitempty"`
	Operands string `json:"operands,omitempty"`
	Text     string `json:"text,omitempty"`
}

var (
	asmSectionRe = regexp.MustCompile(`^\(([^)]+)\)\s+section$`)        // Mach-O
	asmElfSectRe = regexp.MustCompile(`^Disassembly of section (.+):$`) // ELF
	asmFuncRe    = regexp.MustCompile(`^([0-9a-fA-F]+)\s+<(.+)>:$`)
)

// parseObjdumpListing turns objdump -d output into rows. Instruction lines are
// tab-separated ("address:\tbytes\tmnemonic\toperands"); anything else is kept
// verbatim as a note so no line of the listing silently disappears.
func parseObjdumpListing(stdout string) []asmRow {
	var out []asmRow
	for i, raw := range strings.Split(stdout, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := asmSectionRe.FindStringSubmatch(trimmed); m != nil {
			out = append(out, asmRow{Line: i, Kind: "section", Text: m[1]})
			continue
		}
		if m := asmElfSectRe.FindStringSubmatch(trimmed); m != nil {
			out = append(out, asmRow{Line: i, Kind: "section", Text: m[1]})
			continue
		}
		if m := asmFuncRe.FindStringSubmatch(trimmed); m != nil {
			out = append(out, asmRow{Line: i, Kind: "func", Address: m[1], Text: m[2]})
			continue
		}
		if parts := strings.SplitN(line, "\t", 3); len(parts) == 3 && strings.HasSuffix(parts[0], ":") {
			addr := strings.TrimSuffix(parts[0], ":")
			if _, err := strconv.ParseUint(strings.TrimSpace(addr), 16, 64); err == nil {
				out = append(out, asmRow{
					Line: i, Kind: "insn", Address: strings.TrimSpace(addr),
					Bytes:    strings.TrimSpace(parts[1]),
					Mnemonic: mnemonicOf(parts[2]),
					Operands: operandsOf(parts[2]),
				})
				continue
			}
		}
		out = append(out, asmRow{Line: i, Kind: "note", Text: trimmed})
	}
	return out
}

// splitInsn separates the mnemonic from its operands. Mach-O's objdump puts a tab
// between them, ELF pads with spaces, and a bare mnemonic has neither — so this
// cuts at the first whitespace run, which a mnemonic never contains.
func splitInsn(text string) (mnemonic, operands string) {
	if j := strings.IndexAny(text, " \t"); j >= 0 {
		return strings.TrimSpace(text[:j]), strings.TrimSpace(text[j+1:])
	}
	return strings.TrimSpace(text), ""
}

func mnemonicOf(text string) string { m, _ := splitInsn(text); return m }
func operandsOf(text string) string { _, o := splitInsn(text); return o }

// commandObservation mirrors REA's objdump normalized_result. output_truncated and
// completion_status are REA's own honesty about the 16 MiB shared output cap — the
// UI must show them rather than pretend the listing is complete.
type commandObservation struct {
	Stdout           string `json:"stdout"`
	Stderr           string `json:"stderr"`
	OutputTruncated  bool   `json:"output_truncated"`
	CompletionStatus string `json:"completion_status"`
}

func observationOf(p *db.ArtifactProbe) commandObservation {
	var obs commandObservation
	if p != nil && len(p.Payload) > 0 {
		_ = json.Unmarshal(p.Payload, &obs)
	}
	return obs
}

// probeByLabel finds the newest probe for one objdump view. ListArtifactProbes
// already collapses to newest-per-operation, so this is a straight lookup.
func probeByLabel(probes []*db.ArtifactProbe, label string) *db.ArtifactProbe {
	for _, p := range probes {
		if p.Operation == label {
			return p
		}
	}
	return nil
}

// objdumpViews maps the UI's view name onto objdump's operation name. The two are
// not always the same string: the 结构 tab shows the section table, which objdump
// calls section_headers. (symbols and disassemble happen to match, so a naive
// concatenation appears to work until it silently doesn't for sections.)
var objdumpViews = map[string]string{
	"sections":    "section_headers",
	"symbols":     "symbols",
	"disassemble": "disassemble",
}

// objdumpLabel is the probe label for a view, matching what probePlan stores.
func objdumpLabel(view string) string {
	return "inspect-with-objdump " + objdumpViews[view]
}

// ---- 反汇编的解析缓存 -------------------------------------------------
//
// 16 MiB 的列表解析一次要几百毫秒，而同一个 probe 的 payload 永不改变；每次翻页
// 重解析会让列表用起来像卡住了。缓存按 sha256 + probe id 做键，重新探测会产生新
// 的 probe id，于是自动失效。

const listingCacheMax = 8

var (
	listingMu    sync.Mutex
	listingCache = map[string][]asmRow{}
)

func cachedListing(key string, build func() []asmRow) []asmRow {
	listingMu.Lock()
	if rows, ok := listingCache[key]; ok {
		listingMu.Unlock()
		return rows
	}
	listingMu.Unlock()

	rows := build()

	listingMu.Lock()
	if len(listingCache) >= listingCacheMax {
		// 粗暴但够用：同一时刻在看的产物不会有 8 个，整体丢弃只为封顶内存。
		listingCache = map[string][]asmRow{}
	}
	listingCache[key] = rows
	listingMu.Unlock()
	return rows
}

// ---- HTTP ------------------------------------------------------------

// listingPage is the envelope every view returns, so the UI can render status,
// truncation and paging the same way regardless of which tab is open.
type listingPage struct {
	View        string `json:"view"`
	Status      string `json:"status"` // ok | unavailable | error
	Message     string `json:"message,omitempty"`
	Code        string `json:"code,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Truncated   bool   `json:"truncated"`
	Completion  string `json:"completion,omitempty"`
	Provider    string `json:"provider,omitempty"`
	Total       int    `json:"total"`
	Offset      int    `json:"offset"`
	Limit       int    `json:"limit"`
	Rows        any    `json:"rows"`
}

const (
	listingDefaultLimit = 200
	listingMaxLimit     = 2000
)

// reverseArtifactListing serves the 结构/符号/反汇编 tabs. Sections and symbols
// come from the probes registered with the artifact; the disassembly is the only
// heavy view, so it is fetched on first sight and cached as a probe afterwards.
func (s *Server) reverseArtifactListing(w http.ResponseWriter, r *http.Request) {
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

	view := r.URL.Query().Get("view")
	if view == "" {
		view = "sections"
	}
	offset := queryInt(r, "offset", 0)
	limit := queryInt(r, "limit", listingDefaultLimit)
	if limit <= 0 || limit > listingMaxLimit {
		limit = listingDefaultLimit
	}
	if offset < 0 {
		offset = 0
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	probes, err := pg.ListArtifactProbes(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	if view == "entries" {
		writeContainerEntries(w, probes, q, offset, limit)
		return
	}

	label := objdumpLabel(view)
	probe := probeByLabel(probes, label)

	// 反汇编体量大，登记时不跑；第一次看的时候补跑并落库。
	op, knownView := objdumpViews[view]
	if probe == nil && knownView && op == "disassemble" {
		if _, err := resolveArtifactPath(s.reverseRoot(), a.Path); err != nil {
			writeJSON(w, 200, listingPage{
				View: view, Status: "error", Message: "产物路径已不在允许分析的目录内",
				Rows: []any{}, Limit: limit,
			})
			return
		}
		// 样本已被移走时不要再去跑 objdump：那条英文失败会被存成探测记录，
		// 之后每次打开都显示它，而真正的原因（文件不存在）没有一个字提到。
		if artifactFileMissing(a.Path) {
			writeJSON(w, 200, listingPage{
				View: view, Status: "error", Message: "样本文件已不在磁盘上，无法采集反汇编。",
				Remediation: "把文件放回登记时的路径，或重新登记它现在的位置。",
				Rows:        []any{}, Limit: limit,
			})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		defer cancel()
		got, _ := s.runREAOp(ctx, a.ID, label, "inspect-with-objdump", a.Path, op)
		if err := pg.SaveArtifactProbe(got); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		probe = got
	}

	if probe == nil {
		writeJSON(w, 200, listingPage{
			View: view, Status: "unavailable", Rows: []any{}, Limit: limit,
			Message: "这次登记没有采集到该项。点「重新探测」补上。",
		})
		return
	}
	if probe.Status != "ok" {
		// 这条探测记录可能是样本被移走之后留下的失败（REA 只回一句英文的「target was
		// not found」）。文件现在确实不在，就用说得清的中文说明替换它。
		if artifactFileMissing(a.Path) {
			writeJSON(w, 200, listingPage{
				View: view, Status: "unavailable", Rows: []any{}, Limit: limit,
				Message:     "样本文件已不在磁盘上，这项结果无法更新。",
				Remediation: "把文件放回登记时的路径，或重新登记它现在的位置。",
			})
			return
		}
		writeJSON(w, 200, listingPage{
			View: view, Status: probe.Status, Rows: []any{}, Limit: limit,
			Message: probe.Message, Remediation: probe.Remediation, Code: probe.Code,
		})
		return
	}

	obs := observationOf(probe)
	page := listingPage{
		View: view, Status: "ok", Provider: probe.Provider,
		Truncated: obs.OutputTruncated, Completion: obs.CompletionStatus,
		Offset: offset, Limit: limit,
	}

	switch view {
	case "sections":
		rows := parseObjdumpSections(obs.Stdout)
		page.Total, page.Offset, page.Rows = len(rows), 0, rows
	case "symbols":
		rows := parseObjdumpSymbols(obs.Stdout)
		if q != "" {
			rows = filterSymbols(rows, q)
		}
		page.Total = len(rows)
		page.Rows = pageSlice(rows, offset, limit)
	case "disassemble":
		all := cachedListing(a.SHA256+"|"+strconv.FormatInt(probe.ID, 10), func() []asmRow {
			return parseObjdumpListing(obs.Stdout)
		})
		if q != "" {
			all = filterInstructions(all, q)
		}
		page.Total = len(all)
		page.Rows = pageSlice(all, offset, limit)
	default:
		writeErr(w, 400, "未知的视图："+view)
		return
	}
	writeJSON(w, 200, page)
}

func filterSymbols(rows []objSymbol, q string) []objSymbol {
	out := make([]objSymbol, 0, 64)
	for _, s := range rows {
		if strings.Contains(strings.ToLower(s.Name), q) ||
			strings.Contains(strings.ToLower(s.Section), q) ||
			strings.Contains(strings.ToLower(s.Kind), q) ||
			strings.Contains(strings.ToLower(s.Address), q) {
			out = append(out, s)
		}
	}
	return out
}

// filterInstructions keeps matching instructions plus the section/function banner
// they sit under, so filtered results still say where they live. A banner that
// matches on its own is a result too — searching a function name should surface
// the function even when none of its instructions repeat the name.
func filterInstructions(rows []asmRow, q string) []asmRow {
	out := make([]asmRow, 0, 64)
	var banner *asmRow
	for i := range rows {
		row := rows[i]
		if row.Kind == "section" || row.Kind == "func" {
			if rowMatches(row, q) {
				out = append(out, row)
				banner = nil
				continue
			}
			banner = &rows[i]
			continue
		}
		if !rowMatches(row, q) {
			continue
		}
		if banner != nil {
			out = append(out, *banner)
			banner = nil
		}
		out = append(out, row)
	}
	return out
}

func rowMatches(row asmRow, q string) bool {
	hay := row.Address + " " + row.Bytes + " " + row.Mnemonic + " " + row.Operands + " " + row.Text
	return strings.Contains(strings.ToLower(hay), q)
}

func pageSlice[T any](rows []T, offset, limit int) []T {
	if offset >= len(rows) {
		return []T{}
	}
	end := offset + limit
	if end > len(rows) {
		end = len(rows)
	}
	return rows[offset:end]
}
