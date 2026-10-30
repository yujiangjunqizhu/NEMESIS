package server

import (
	"archive/zip"
	"context"
	"encoding/binary"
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

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 容器条目（安装包 / ASAR / zip）：平台原生探测
// =====================================================================
//
// REA 的 artifact graph 只认它建模过的容器（实测：MSIX 认，NSIS 不认），而交付产物
// 最常见的形态恰恰是安装包。没有这一项时，右侧「结构」页签对 asar/安装包永远是空的
// ——用户只能先手工解压再逐个登记。
//
// 这里不重造解包器：ASAR 头部是公开格式，直接读；zip 走标准库；其余交给宿主上的
// 7-Zip（可选引擎，未安装时如实报不可用）。解析失败不抛给调用方，落一条 error 探测，
// 让 UI 说出原因。

const (
	containerEntriesProbeLabel = "container-entries"
	// 条目上限：一个 92MB 的 ASAR 有 1.4 万条。再多也不是给人看的，截断并明示。
	containerEntriesMax = 20000
	// ASAR 头部 JSON 上限，防恶意头部声明一个巨大的长度。
	containerAsarHeaderMax = 64 << 20
	containerSevenZipMax    = 32 << 20
)

type containerEntry struct {
	Name     string `json:"name"`
	Size     int64  `json:"size,omitempty"`
	Packed   int64  `json:"packed,omitempty"`
	Kind     string `json:"kind,omitempty"` // file | dir
	Unpacked bool   `json:"unpacked,omitempty"`
}

type containerListing struct {
	Format    string           `json:"format"`
	Source    string           `json:"source"` // asar | zip | 7-Zip
	Entries   []containerEntry `json:"entries"`
	Total     int              `json:"total"`
	Truncated bool             `json:"truncated"`
	Note      string           `json:"note,omitempty"`
}

// containerEntriesProbe runs after the REA probes. It returns nil when the file is
// simply not a container — a plain PE must not carry an "install 7-Zip" row.
func (s *Server) containerEntriesProbe(ctx context.Context, a *db.Artifact) *db.ArtifactProbe {
	lower := strings.ToLower(a.Path)
	var (
		listing *containerListing
		err     error
	)
	switch {
	case strings.HasSuffix(lower, ".asar"):
		listing, err = asarContainerListing(a.Path)
	case detectFormatByMagic(a.Path) == "zip":
		listing, err = zipContainerListing(a.Path)
	case potentialContainerExt(lower):
		listing, err = sevenZipContainerListing(ctx, a.Path)
		if err == nil && listing == nil {
			// 7-Zip 能开但里面没有条目（普通 PE / DLL），或宿主没有 7-Zip。
			if _, lookErr := look7z(); lookErr != nil && definiteContainerExt(lower) {
				return &db.ArtifactProbe{
					ArtifactID: a.ID, Operation: containerEntriesProbeLabel, Status: "unavailable",
					Code:        "sevenzip_missing",
					Provider:    "platform",
					Message:     "没有可用的 7-Zip，无法枚举该容器。",
					Remediation: "安装 7-Zip（二进制名 7zz/7z）后点「重新探测」；Docker 镜像已内置。",
				}
			}
			return nil
		}
	default:
		return nil
	}

	if err != nil {
		return &db.ArtifactProbe{
			ArtifactID: a.ID, Operation: containerEntriesProbeLabel, Status: "error",
			Provider: "platform", Message: "读取容器条目失败：" + err.Error(),
		}
	}
	if listing == nil || len(listing.Entries) == 0 {
		return nil
	}
	payload, err := json.Marshal(listing)
	if err != nil {
		return nil
	}
	return &db.ArtifactProbe{
		ArtifactID: a.ID, Operation: containerEntriesProbeLabel,
		Status: "ok", Provider: listing.Source, Payload: payload,
	}
}

// writeContainerEntries serves view=entries from the platform-native probe.
func writeContainerEntries(w http.ResponseWriter, probes []*db.ArtifactProbe, q string, offset, limit int) {
	probe := probeByLabel(probes, containerEntriesProbeLabel)
	if probe == nil {
		writeJSON(w, 200, listingPage{
			View: "entries", Status: "unavailable", Rows: []any{}, Offset: offset, Limit: limit,
			Message: "这次登记没有采集到容器条目（该文件不是容器，或探测时缺少解包引擎）。点「重新探测」补上。",
		})
		return
	}
	if probe.Status != "ok" {
		writeJSON(w, 200, listingPage{
			View: "entries", Status: probe.Status, Rows: []any{}, Offset: offset, Limit: limit,
			Message: probe.Message, Remediation: probe.Remediation, Code: probe.Code,
		})
		return
	}
	var listing containerListing
	if err := json.Unmarshal(probe.Payload, &listing); err != nil {
		writeJSON(w, 200, listingPage{
			View: "entries", Status: "error", Rows: []any{}, Offset: offset, Limit: limit,
			Message: "条目数据损坏：" + err.Error(),
		})
		return
	}
	rows := listing.Entries
	if q != "" {
		needle := strings.ToLower(q)
		filtered := make([]containerEntry, 0, len(rows))
		for _, r := range rows {
			if strings.Contains(strings.ToLower(r.Name), needle) {
				filtered = append(filtered, r)
			}
		}
		rows = filtered
	}
	writeJSON(w, 200, listingPage{
		View: "entries", Status: "ok", Provider: probe.Provider,
		Truncated: listing.Truncated, Total: len(rows), Offset: offset, Limit: limit,
		Rows: pageSlice(rows, offset, limit),
	})
}

// potentialContainerExt covers files 7-Zip may peel: installers and archives. A
// plain PE is included because NSIS payloads live there; no entries means nil,
// so it costs one cheap listing and stays silent.
func potentialContainerExt(lower string) bool {
	switch filepath.Ext(lower) {
	case ".exe", ".msi", ".msix", ".appx", ".7z", ".tar", ".gz", ".tgz", ".xz",
		".bz2", ".tbz2", ".cab", ".deb", ".rpm", ".dmg", ".iso", ".jar", ".whl":
		return true
	}
	return false
}

// definiteContainerExt is the subset where "no 7-Zip" is the only reason we could
// not list it. For .exe the file may simply not be an installer, so staying silent
// is the honest answer.
func definiteContainerExt(lower string) bool {
	switch filepath.Ext(lower) {
	case ".msi", ".msix", ".appx", ".7z", ".tar", ".gz", ".tgz", ".xz", ".bz2",
		".tbz2", ".cab", ".deb", ".rpm", ".dmg", ".iso", ".jar", ".whl":
		return true
	}
	return false
}

func look7z() (string, error) {
	for _, name := range []string{"7zz", "7z", "7za"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

// ---- ASAR -------------------------------------------------------------

// asarNode mirrors the subset of Electron's header format we need. The header is
// nested {"files": {name: node}}; leaves carry size/offset and an `unpacked` flag
// for entries stored beside the archive in <name>.unpacked/.
type asarNode struct {
	Files    map[string]asarNode `json:"files"`
	Size     int64               `json:"size"`
	Unpacked bool                `json:"unpacked"`
}

func asarContainerListing(path string) (*containerListing, error) {
	entries, truncated, err := readAsarEntries(path)
	if err != nil {
		return nil, err
	}
	return &containerListing{
		Format: "asar", Source: "asar", Entries: entries,
		Total: len(entries), Truncated: truncated,
	}, nil
}

func readAsarEntries(path string) ([]containerEntry, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	var head [16]byte
	if _, err := io.ReadFull(f, head[:]); err != nil {
		return nil, false, fmt.Errorf("不是有效的 ASAR（头部不足 16 字节）")
	}
	if binary.LittleEndian.Uint32(head[0:4]) != 4 {
		return nil, false, fmt.Errorf("不是有效的 ASAR（魔数不符）")
	}
	jsonSize := binary.LittleEndian.Uint32(head[12:16])
	if jsonSize == 0 || jsonSize > containerAsarHeaderMax {
		return nil, false, fmt.Errorf("ASAR 头部长度异常：%d", jsonSize)
	}
	raw := make([]byte, jsonSize)
	if _, err := io.ReadFull(f, raw); err != nil {
		return nil, false, fmt.Errorf("读取 ASAR 头部失败：%w", err)
	}
	var root asarNode
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, false, fmt.Errorf("解析 ASAR 头部失败：%w", err)
	}
	entries := make([]containerEntry, 0, 256)
	truncated := walkAsar(root.Files, "", &entries)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, truncated, nil
}

func walkAsar(files map[string]asarNode, prefix string, out *[]containerEntry) bool {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		node := files[name]
		full := name
		if prefix != "" {
			full = prefix + "/" + name
		}
		if len(node.Files) > 0 {
			if walkAsar(node.Files, full, out) {
				return true
			}
			continue
		}
		if len(*out) >= containerEntriesMax {
			return true
		}
		*out = append(*out, containerEntry{
			Name: full, Size: node.Size, Kind: "file", Unpacked: node.Unpacked,
		})
	}
	return false
}

// ---- zip / msix / apk -------------------------------------------------

func zipContainerListing(path string) (*containerListing, error) {
	r, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	entries := make([]containerEntry, 0, len(r.File))
	truncated := false
	for _, f := range r.File {
		if len(entries) >= containerEntriesMax {
			truncated = true
			break
		}
		kind := "file"
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			kind = "dir"
		}
		entries = append(entries, containerEntry{
			Name: f.Name, Size: int64(f.UncompressedSize64), Packed: int64(f.CompressedSize64), Kind: kind,
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return &containerListing{
		Format: "zip", Source: "zip", Entries: entries, Total: len(entries), Truncated: truncated,
	}, nil
}

// ---- 7-Zip ------------------------------------------------------------

// sevenZipContainerListing lists installers/archives. A non-zero exit with no
// output (out of memory, unreadable file) is an error; "this PE has no embedded
// archive" shows up as a successful listing with zero entries and is not.
func sevenZipContainerListing(ctx context.Context, path string) (*containerListing, error) {
	bin, err := look7z()
	if err != nil {
		return nil, nil
	}
	c, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, bin, "l", "-slt", "--", path)
	out := &cappedBuffer{limit: containerSevenZipMax}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	err = cmd.Run()
	if err != nil && strings.TrimSpace(out.String()) == "" {
		return nil, fmt.Errorf("7-Zip 执行失败：%w", err)
	}
	entries, truncated := parse7zSlt(out.String())
	if len(entries) == 0 {
		return nil, nil
	}
	return &containerListing{
		Format: "archive", Source: "7-Zip", Entries: entries,
		Total: len(entries), Truncated: truncated || out.truncated,
	}, nil
}

// parse7zSlt reads `7z l -slt` blocks. The first block describes the archive
// itself (Type = ...) and is skipped; entry blocks carry Path plus Size and/or
// Packed Size (directories use Folder = +).
func parse7zSlt(text string) ([]containerEntry, bool) {
	var (
		entries   []containerEntry
		cur       map[string]string
		started   bool
		truncated bool
	)
	flush := func() {
		if cur == nil {
			return
		}
		if _, isArchive := cur["Type"]; isArchive {
			cur = nil
			return
		}
		name := cur["Path"]
		if name == "" {
			cur = nil
			return
		}
		folder := cur["Folder"] == "+"
		sizeStr, hasSize := cur["Size"]
		packedStr, hasPacked := cur["Packed Size"]
		if !hasSize && !hasPacked && !folder {
			cur = nil
			return
		}
		if len(entries) >= containerEntriesMax {
			truncated = true
			cur = nil
			return
		}
		var size, packed int64
		if hasSize {
			size, _ = strconv.ParseInt(strings.TrimSpace(sizeStr), 10, 64)
		}
		if hasPacked {
			packed, _ = strconv.ParseInt(strings.TrimSpace(packedStr), 10, 64)
		}
		kind := "file"
		if folder {
			kind = "dir"
		}
		entries = append(entries, containerEntry{Name: name, Size: size, Packed: packed, Kind: kind})
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "----------") {
			started = true
			flush()
			continue
		}
		if !started || line == "" {
			flush()
			continue
		}
		if k, v, ok := strings.Cut(line, " = "); ok {
			if cur == nil {
				cur = map[string]string{}
			}
			cur[k] = v
		}
	}
	flush()
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, truncated
}
