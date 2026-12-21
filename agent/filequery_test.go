package agent

// file_query / js_extract 的回归测试。
//
// 重点锁住三件容易回退的事:
//  1. **目录隔离**:只能读任务工作目录内的文件(平台配置/其它任务必须被拒绝);
//  2. **定向返回**:search 只回匹配行与总数,不再整段打印;
//  3. **提取去重**:js_extract 同一结果只出现一次。

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	einotool "github.com/cloudwego/eino/components/tool"
)

func newTaskToolSet(t *testing.T) (*ToolSet, string) {
	t.Helper()
	taskDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(taskDir, "i1"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	ts := NewToolSet(nil, "work#1")
	ts.SetHTTPWorkDir(filepath.Join(taskDir, "i1"))
	return ts, taskDir
}

func toolCall(t *testing.T, tool einotool.BaseTool, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out, err := tool.(einotool.InvokableTool).InvokableRun(context.Background(), string(raw))
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	return out
}

func mustDecodeJSON(t *testing.T, s string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, s)
	}
}

func TestFileQuerySearchSliceInfo(t *testing.T) {
	ts, taskDir := newTaskToolSet(t)
	path := filepath.Join(taskDir, "i1", "bundle.js")
	var b strings.Builder
	for i := 1; i <= 60; i++ {
		if i == 7 || i == 42 {
			b.WriteString("var token = \"secret\";\n")
		} else {
			b.WriteString("console.log(\"xxxxxxxxxx\");\n")
		}
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	// search:只回匹配行 + 总数
	out := toolCall(t, ts.fileQuery(), map[string]any{"path": "bundle.js", "pattern": "token"})
	var res struct {
		Total   int `json:"total_matches"`
		Matches []struct {
			Line int    `json:"line"`
			Text string `json:"text"`
		} `json:"matches"`
	}
	mustDecodeJSON(t, out, &res)
	if res.Total != 2 || len(res.Matches) != 2 {
		t.Fatalf("search 命中数错误: %+v", res)
	}
	if res.Matches[0].Line != 7 || !strings.Contains(res.Matches[0].Text, "token") {
		t.Fatalf("行号/内容错误: %+v", res.Matches[0])
	}

	// slice:指定区间
	out = toolCall(t, ts.fileQuery(), map[string]any{"path": "bundle.js", "mode": "slice", "offset": 40, "limit": 3})
	var sl struct {
		Returned int    `json:"returned"`
		Content  string `json:"content"`
	}
	mustDecodeJSON(t, out, &sl)
	if sl.Returned != 3 || !strings.Contains(sl.Content, "42:") {
		t.Fatalf("slice 结果错误: %+v", sl)
	}

	// info:哈希 + changed 标志(同一意图内第二次应为 false)
	out = toolCall(t, ts.fileQuery(), map[string]any{"path": "bundle.js", "mode": "info"})
	var info1 struct {
		Hash    string `json:"sha256"`
		Lines   int    `json:"lines"`
		Changed bool   `json:"changed"`
	}
	mustDecodeJSON(t, out, &info1)
	if info1.Hash == "" || info1.Lines != 60 || !info1.Changed {
		t.Fatalf("info 首次结果错误: %+v", info1)
	}
	out = toolCall(t, ts.fileQuery(), map[string]any{"path": "bundle.js", "mode": "info"})
	var info2 struct {
		Changed bool `json:"changed"`
	}
	mustDecodeJSON(t, out, &info2)
	if info2.Changed {
		t.Fatal("未修改的文件第二次 info 应报告 changed=false")
	}
}

// 主机任意路径现在默认可读（与 Bash/PowerShell 一致），越界读取写审计日志。
func TestFileQueryHostReadAllowed(t *testing.T) {
	ts, taskDir := newTaskToolSet(t)
	outside := filepath.Join(taskDir, "..", "secret.txt")
	_ = os.WriteFile(outside, []byte("platform secret"), 0o600)
	out := toolCall(t, ts.fileQuery(), map[string]any{"path": outside, "mode": "text"})
	if !strings.Contains(out, "platform secret") {
		t.Fatalf("绝对路径主机读取应成功: %s", out)
	}
	out = toolCall(t, ts.fileQuery(), map[string]any{"path": "../../secret.txt", "mode": "info"})
	if !strings.Contains(out, "sha256") {
		t.Fatalf("相对路径越界读取应成功: %s", out)
	}
}

func TestFileQueryGzip(t *testing.T) {
	ts, taskDir := newTaskToolSet(t)
	path := filepath.Join(taskDir, "i1", "resp.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	zw := gzip.NewWriter(f)
	_, _ = zw.Write([]byte("line-one\nNEEDLE here\nline-three\n"))
	_ = zw.Close()
	_ = f.Close()

	out := toolCall(t, ts.fileQuery(), map[string]any{"path": "resp.gz", "pattern": "NEEDLE"})
	if !strings.Contains(out, "NEEDLE here") {
		t.Fatalf("gzip 未自动解压: %s", out)
	}
}

// 对话型 agent(pentest/auto)没有 ToolSet 工作目录,通过 ctx 上的会话目录读取。
func TestFileQueryUsesContextWorkRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello NEEDLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "pentest") // 刻意不 SetHTTPWorkDir
	raw, _ := json.Marshal(map[string]any{"path": "a.txt", "pattern": "NEEDLE"})
	out, err := ts.fileQuery().(einotool.InvokableTool).InvokableRun(WithWorkRoot(context.Background(), dir), string(raw))
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(out, "NEEDLE") {
		t.Fatalf("ctx 工作目录未生效: %s", out)
	}
}

func TestJSExtractPresets(t *testing.T) {
	ts, taskDir := newTaskToolSet(t)
	js := `
const api = "https://api.example.com/v1";
fetch("/api/user/login");
var jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij";
-----BEGIN RSA PRIVATE KEY-----
const r = { path: "/dashboard", component: Home };
//# sourceMappingURL=app.js.map
const k = process.env.API_SECRET;
function generateMnemonic() { return ""; }  // 助记词
`
	path := filepath.Join(taskDir, "i1", "app.js")
	if err := os.WriteFile(path, []byte(js), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := toolCall(t, ts.jsExtract(), map[string]any{
		"path":    "app.js",
		"presets": []string{"endpoints", "secrets", "routes", "wallets", "sourcemaps", "env"},
	})
	for _, want := range []string{
		"https://api.example.com/v1", "/api/user/login", "eyJhbGciOiJIUzI1NiJ9",
		"BEGIN RSA PRIVATE KEY", "/dashboard", "app.js.map", "API_SECRET",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("缺少提取项 %q: %s", want, out)
		}
	}

	// 去重:同一 URL 只出现一次。
	var res struct {
		Endpoints struct {
			Items []string `json:"items"`
		} `json:"endpoints"`
	}
	mustDecodeJSON(t, out, &res)
	seen := map[string]bool{}
	for _, it := range res.Endpoints.Items {
		if seen[it] {
			t.Fatalf("endpoints 未去重: %v", res.Endpoints.Items)
		}
		seen[it] = true
	}
}
