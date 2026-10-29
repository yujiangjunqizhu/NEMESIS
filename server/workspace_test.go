package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testWorkspaceServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	return &Server{m: &Manager{dir: dir}}, dir
}

// 词法上的 ".." 由 filepath.Clean 折叠，这条一直是对的；加符号链接检查后不能回归。
func TestWSResolveConfinesToRoot(t *testing.T) {
	s, dir := testWorkspaceServer(t)
	// macOS 的 t.TempDir() 在 /var 下,而 /var 是指向 /private/var 的符号链接；
	// wsResolve 会先把根解析成真实路径,期望值也要用同一形态。
	canonicalDir := dir
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		canonicalDir = resolved
	}

	if abs, ok := s.wsResolve("a/b.txt"); !ok || abs != filepath.Join(canonicalDir, "a", "b.txt") {
		t.Fatalf("普通路径应放行：abs=%q ok=%v", abs, ok)
	} else if got := s.wsRel(abs); got != "a/b.txt" {
		t.Fatalf("wsRel 应与 wsResolve 使用同一基准：%q", got)
	}
	// ".." 的语义是"折叠到根内"，不是拒绝：/a/../../etc → <root>/etc，仍在根里。
	if abs, ok := s.wsResolve("../../etc/passwd"); !ok ||
		!strings.HasPrefix(abs, canonicalDir+string(os.PathSeparator)) {
		t.Fatalf(".. 应被折叠到根内而不是逃逸：abs=%q ok=%v", abs, ok)
	}
	// 尚不存在的嵌套路径要能解析——文件管理器的“新建/写入”走的就是这条。
	if _, ok := s.wsResolve("new/dir/file.txt"); !ok {
		t.Fatal("不存在的嵌套路径应可解析（供写入/建目录）")
	}
}

// 工作区里的符号链接不能成为逃逸通道：agent 的 Bash 和解包产物都能造出链接，
// 而 os.ReadFile / os.WriteFile / http.ServeFile 默认都会跟随它。
func TestWSResolveRejectsSymlinkEscape(t *testing.T) {
	s, dir := testWorkspaceServer(t)
	outside := t.TempDir()

	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Skipf("无法创建符号链接（%v），跳过", err)
	}
	if _, ok := s.wsResolve("escape/secret.txt"); ok {
		t.Fatal("经符号链接目录逃到根外应被拒绝")
	}

	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("无法创建符号链接（%v），跳过", err)
	}
	if _, ok := s.wsResolve("link.txt"); ok {
		t.Fatal("指向根外文件的符号链接应被拒绝")
	}
}

// 指向根内的链接是正常用法（比如同一份产物挂两个名字），不能误伤。
func TestWSResolveAllowsSymlinkInsideRoot(t *testing.T) {
	s, dir := testWorkspaceServer(t)
	real := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(real, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "alias.txt")); err != nil {
		t.Skipf("无法创建符号链接（%v），跳过", err)
	}
	if _, ok := s.wsResolve("alias.txt"); !ok {
		t.Fatal("指向根内的符号链接应放行")
	}
}

// 根目录本身是符号链接时（Docker 卷、开发机布局），子路径解析不能被误判成逃逸。
func TestWSResolveWithSymlinkedRoot(t *testing.T) {
	realDir := t.TempDir()
	linkRoot := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(realDir, linkRoot); err != nil {
		t.Skipf("无法创建符号链接（%v），跳过", err)
	}
	s := &Server{m: &Manager{dir: linkRoot}}
	if _, ok := s.wsResolve("sub/file.txt"); !ok {
		t.Fatal("根目录是符号链接时应正常解析子路径")
	}
}

// 端到端：写入接口不能经符号链接改到根外文件。
func TestWSWriteRejectsSymlinkEscape(t *testing.T) {
	s, dir := testWorkspaceServer(t)
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("无法创建符号链接（%v），跳过", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/workspace/write",
		strings.NewReader(`{"path":"link.txt","content":"pwned"}`))
	w := httptest.NewRecorder()
	s.wsWrite(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("经符号链接写入应返回 400，得到 %d：%s", w.Code, w.Body.String())
	}
	got, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Fatalf("根外文件被改写：%q", got)
	}
}
