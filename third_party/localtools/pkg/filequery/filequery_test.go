package filequery

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveConfinement(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "i1", "a.js")
	if err := os.MkdirAll(filepath.Dir(inside), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(inside, []byte("x"), 0o644)
	if _, err := Resolve(root, inside); err != nil {
		t.Fatalf("root 内绝对路径应允许: %v", err)
	}
	outside := filepath.Join(root, "..", "secret.txt")
	_ = os.WriteFile(outside, []byte("s"), 0o600)
	if _, err := Resolve(root, outside); err == nil || !strings.Contains(err.Error(), "拒绝") {
		t.Fatalf("越界应拒绝, got %v", err)
	}
	if _, err := Resolve(root, "../../etc/passwd"); err == nil {
		t.Fatal("路径穿越应拒绝")
	}
}

func TestSearchAndSlice(t *testing.T) {
	text := "a\nNEEDLE one\nb\nNEEDLE two\nc\n"
	r := Search(text, "NEEDLE", false, 0, 0, 10)
	if r.Total != 2 || r.Returned != 2 || r.Matches[0].Line != 2 {
		t.Fatalf("search 结果错误: %+v", r)
	}
	// 分页:跳过第一条
	r = Search(text, "NEEDLE", false, 0, 1, 10)
	if r.Total != 2 || r.Returned != 1 || r.Matches[0].Line != 4 {
		t.Fatalf("search offset 错误: %+v", r)
	}
	// 非法正则退化为字面子串
	r = Search("x(a\nx(a\n", "x(", false, 0, 0, 5)
	if r.Total != 2 {
		t.Fatalf("非法正则应退化为字面匹配: %+v", r)
	}
	s := Slice(text, 1, 2, 100)
	if s.Returned != 2 || !strings.Contains(s.Content, "2: NEEDLE one") || s.Lines != 5 {
		t.Fatalf("slice 结果错误: %+v", s)
	}
}

func TestReadGzip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.gz")
	f, _ := os.Create(p)
	zw := gzip.NewWriter(f)
	_, _ = zw.Write([]byte("hello\nworld\n"))
	_ = zw.Close()
	_ = f.Close()
	data, _, err := Read(p)
	if err != nil || !strings.Contains(string(data), "world") {
		t.Fatalf("gzip 解压失败: %v %q", err, data)
	}
}
