package server

import (
	"archive/zip"
	"encoding/binary"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

func writeTestAsar(t *testing.T, path string, header map[string]any) {
	t.Helper()
	raw, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var head [16]byte
	binary.LittleEndian.PutUint32(head[0:4], 4)
	binary.LittleEndian.PutUint32(head[4:8], uint32(len(raw)+8))
	binary.LittleEndian.PutUint32(head[8:12], uint32(len(raw)+8))
	binary.LittleEndian.PutUint32(head[12:16], uint32(len(raw)))
	if _, err := f.Write(head[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(raw); err != nil {
		t.Fatal(err)
	}
}

func TestReadAsarEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.asar")
	writeTestAsar(t, path, map[string]any{
		"files": map[string]any{
			"a.txt": map[string]any{"size": 3, "offset": "0"},
			"sub": map[string]any{"files": map[string]any{
				"b.node": map[string]any{"size": 99, "unpacked": true, "offset": "3"},
			}},
		},
	})
	entries, truncated, err := readAsarEntries(path)
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Fatal("不应截断")
	}
	want := []containerEntry{
		{Name: "a.txt", Size: 3, Kind: "file"},
		{Name: "sub/b.node", Size: 99, Kind: "file", Unpacked: true},
	}
	if len(entries) != len(want) {
		t.Fatalf("条目数 %d，期望 %d：%+v", len(entries), len(want), entries)
	}
	for i := range want {
		if entries[i] != want[i] {
			t.Errorf("第 %d 条 = %+v，期望 %+v", i, entries[i], want[i])
		}
	}
}

func TestReadAsarEntriesRejectsGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.asar")
	if err := os.WriteFile(path, []byte("not an asar at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readAsarEntries(path); err == nil {
		t.Fatal("损坏的 asar 应返回错误")
	}
}

func TestZipContainerListing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.msix")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	if _, err := zw.Create("AppxManifest.xml"); err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Create("Assets/logo.png"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()

	listing, err := zipContainerListing(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(listing.Entries) != 2 || listing.Source != "zip" {
		t.Fatalf("条目不对：%+v", listing)
	}
	if listing.Entries[0].Name != "AppxManifest.xml" {
		t.Errorf("条目应排序：%+v", listing.Entries)
	}
}

func TestParse7zSlt(t *testing.T) {
	text := `Path = install.exe
Type = Nsis
Physical Size = 440974010
----------
Path = $PLUGINSDIR/System.dll
Size = 7092
Packed Size = 7000
Folder = -
----------
Path = $PLUGINSDIR
Size =
Packed Size =
Folder = +
`
	entries, truncated := parse7zSlt(text)
	if truncated {
		t.Fatal("不应截断")
	}
	if len(entries) != 2 {
		t.Fatalf("条目数 %d，期望 2（归档自身块要跳过）：%+v", len(entries), entries)
	}
	// 排序后目录在前（'$PLUGINSDIR' < '$PLUGINSDIR/System.dll'）。
	if entries[0].Kind != "dir" || entries[0].Name != "$PLUGINSDIR" {
		t.Errorf("目录条目不对：%+v", entries[0])
	}
	if entries[1].Size != 7092 || entries[1].Packed != 7000 {
		t.Errorf("文件条目不对：%+v", entries[1])
	}
}

func TestWriteContainerEntries(t *testing.T) {
	payload, _ := json.Marshal(containerListing{
		Format: "asar", Source: "asar", Total: 2,
		Entries: []containerEntry{{Name: "b.js", Size: 2}, {Name: "a.js", Size: 1}},
	})
	probes := []*db.ArtifactProbe{{
		Operation: containerEntriesProbeLabel, Status: "ok", Provider: "asar", Payload: payload,
	}}
	w := httptest.NewRecorder()
	writeContainerEntries(w, probes, "a.j", 0, 10)
	var page struct {
		Status string           `json:"status"`
		Total  int              `json:"total"`
		Rows   []containerEntry `json:"rows"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Status != "ok" || page.Total != 1 || len(page.Rows) != 1 || page.Rows[0].Name != "a.js" {
		t.Fatalf("过滤结果不对：%s", w.Body.String())
	}
}

func TestWriteContainerEntriesMissingProbe(t *testing.T) {
	w := httptest.NewRecorder()
	writeContainerEntries(w, nil, "", 0, 10)
	var page struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Status != "unavailable" || page.Message == "" {
		t.Fatalf("缺探测时应说明原因：%s", w.Body.String())
	}
}
