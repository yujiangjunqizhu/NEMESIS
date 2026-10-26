package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 函数级版本对比（1-day 入口）
// =====================================================================
//
// 分节表只能回答"哪个段变大了"；补丁分析真正要的是"哪些函数变了"。这里复用
// 登记时缓存的 objdump 反汇编：按 <symbol>: 切块，对每条指令做规范化（地址归一化）
// 后取哈希，再按符号名对比。不做反编译差异，也不猜语义——只把审查范围从整段代码
// 缩到几个函数。

type funcFingerprint struct {
	Name         string `json:"name"`
	Address      string `json:"address"`
	Instructions int    `json:"instructions"`
	Hash         string `json:"-"`
}

type funcRef struct {
	Name         string `json:"name"`
	Address      string `json:"address"`
	Instructions int    `json:"instructions"`
}

type funcChange struct {
	Name  string  `json:"name"`
	Left  funcRef `json:"left"`
	Right funcRef `json:"right"`
}

const funcDiffLimit = 300

var longHex = regexp.MustCompile(`0x[0-9a-fA-F]{6,}|\b[0-9a-fA-F]{8,}\b`)

// normalizeInstruction drops the address/byte columns and normalizes long hex
// values (branch targets, absolute addresses) so a pure layout shift does not
// mark every function as changed. Small immediates (sizes, offsets) stay.
func normalizeInstruction(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	// Mach-O/ELF objdump put the address and raw bytes in the first tab-separated
	// column, then the mnemonic and operands. Using the tab boundary is more
	// reliable than guessing which space-separated token is a byte pair (a
	// four-letter mnemonic can be all hex characters).
	if strings.Contains(line, "\t") {
		parts := strings.Split(line, "\t")
		if len(parts) >= 2 {
			text := strings.TrimSpace(parts[1])
			if len(parts) > 2 {
				text += " " + strings.TrimSpace(strings.Join(parts[2:], " "))
			}
			if text != "" {
				line = text
			}
		}
	} else if i := strings.IndexByte(line, ':'); i > 0 {
		// No tabs: drop the leading "addr:" token, then any byte tokens.
		toks := strings.Fields(line[i+1:])
		for len(toks) > 0 && isHexByteToken(toks[0]) {
			toks = toks[1:]
		}
		line = strings.Join(toks, " ")
	}
	line = strings.Join(strings.Fields(line), " ")
	return longHex.ReplaceAllString(line, "<addr>")
}

func isHexByteToken(tok string) bool {
	if len(tok) != 2 {
		return false
	}
	_, err := strconv.ParseUint(tok, 16, 8)
	return err == nil
}

// parseObjdumpFunctions splits objdump disassembly into per-symbol blocks.
func parseObjdumpFunctions(stdout string) map[string]funcFingerprint {
	out := map[string]funcFingerprint{}
	var current string
	var address string
	var insns []string
	flush := func() {
		if current == "" {
			return
		}
		h := sha256.Sum256([]byte(strings.Join(insns, "\n")))
		name := current
		if _, exists := out[name]; exists {
			for i := 2; ; i++ {
				candidate := fmt.Sprintf("%s#%d", current, i)
				if _, taken := out[candidate]; !taken {
					name = candidate
					break
				}
			}
		}
		out[name] = funcFingerprint{Name: name, Address: address, Instructions: len(insns), Hash: hex.EncodeToString(h[:])}
	}
	for _, raw := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if idx := strings.LastIndex(line, "<"); idx > 0 && strings.HasSuffix(line, ">:") {
			flush()
			current = strings.TrimSuffix(line[idx+1:], ">:")
			address = strings.Fields(line)[0]
			insns = insns[:0]
			continue
		}
		if current == "" {
			continue
		}
		// Instruction lines start with a hex address followed by ':'. Section
		// headers and prose are skipped.
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if _, err := strconv.ParseUint(line[:colon], 16, 64); err != nil {
			continue
		}
		if insn := normalizeInstruction(line); insn != "" {
			insns = append(insns, insn)
		}
	}
	flush()
	return out
}

func (s *Server) functionTable(a *db.Artifact) (map[string]funcFingerprint, string) {
	probes, err := s.m.pg.ListArtifactProbes(a.ID)
	if err != nil {
		return nil, err.Error()
	}
	for _, p := range probes {
		if p.Operation != "inspect-with-objdump disassemble" {
			continue
		}
		if p.Status != "ok" {
			return nil, firstNonEmpty(p.Message, p.Remediation, "反汇编不可用")
		}
		var payload struct {
			Stdout string `json:"stdout"`
		}
		if err := json.Unmarshal(p.Payload, &payload); err != nil {
			return nil, "无法解析已缓存的反汇编"
		}
		fns := parseObjdumpFunctions(payload.Stdout)
		if len(fns) == 0 {
			return nil, "反汇编里没有可识别的函数符号（可能是 stripped 文件）"
		}
		return fns, ""
	}
	return nil, "还没有反汇编探测结果，请先重新探测"
}

func diffFunctions(left, right map[string]funcFingerprint) (added, removed []funcRef, changed []funcChange, unchanged int) {
	added, removed, changed = []funcRef{}, []funcRef{}, []funcChange{}
	for name, l := range left {
		r, ok := right[name]
		if !ok {
			if len(removed) < funcDiffLimit {
				removed = append(removed, funcRef{Name: name, Address: l.Address, Instructions: l.Instructions})
			}
			continue
		}
		if l.Hash == r.Hash {
			unchanged++
			continue
		}
		if len(changed) < funcDiffLimit {
			changed = append(changed, funcChange{
				Name:  name,
				Left:  funcRef{Name: name, Address: l.Address, Instructions: l.Instructions},
				Right: funcRef{Name: name, Address: r.Address, Instructions: r.Instructions},
			})
		}
	}
	for name, r := range right {
		if _, ok := left[name]; !ok && len(added) < funcDiffLimit {
			added = append(added, funcRef{Name: name, Address: r.Address, Instructions: r.Instructions})
		}
	}
	sort.Slice(added, func(i, j int) bool { return added[i].Name < added[j].Name })
	sort.Slice(removed, func(i, j int) bool { return removed[i].Name < removed[j].Name })
	sort.Slice(changed, func(i, j int) bool { return changed[i].Name < changed[j].Name })
	return added, removed, changed, unchanged
}

// funcDiffPayload is attached to the artifact compare response.
type funcDiffPayload struct {
	Added          []funcRef    `json:"added"`
	Removed        []funcRef    `json:"removed"`
	Changed        []funcChange `json:"changed"`
	UnchangedCount int          `json:"unchanged_count"`
	Truncated      bool         `json:"truncated"`
}
