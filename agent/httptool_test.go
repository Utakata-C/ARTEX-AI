package agent

// 内置 HTTP 执行器(http_request)的回归测试。
//
// 锁住四件事:
//  1. 请求真的发出去了,响应结构化返回(status/headers/body);
//  2. UA 使用任务稳定值(这里回落 cover.UA),不会引入 "httpagent/1.0.0" 这类新指纹;
//  3. 4xx 属于正常结果,不是工具失败(渗透里 403/500 往往是关键信息);
//  4. 超大响应体落盘而不是整段塞给模型(与 maxToolOutputChars 一致)。

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	einotool "github.com/cloudwego/eino/components/tool"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jaykwok/artex/cover"
	hamodel "httpagent/pkg/model"
)

func callHTTPTool(t *testing.T, ts *ToolSet, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	out, err := ts.httpRequest().(einotool.InvokableTool).InvokableRun(context.Background(), string(raw))
	if err != nil {
		t.Fatalf("tool call returned error: %v", err)
	}
	return out
}

func TestHTTPRequestToolSendsRequest(t *testing.T) {
	var gotUA, gotCustom, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.UserAgent()
		gotCustom = r.Header.Get("X-Test")
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		gotBody = string(buf)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "work#1")
	out := callHTTPTool(t, ts, map[string]any{
		"url": srv.URL + "/api", "method": "POST", "json": `{"a":1}`,
		"headers": map[string]string{"X-Test": "v1"},
	})

	if gotCustom != "v1" {
		t.Fatalf("自定义头未透传, got %q", gotCustom)
	}
	if gotBody != `{"a":1}` {
		t.Fatalf("JSON body 未正确发送, got %q", gotBody)
	}
	if gotUA != cover.UA {
		t.Fatalf("UA 应为任务稳定值 cover.UA, got %q", gotUA)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("result not JSON: %v\n%s", err, out)
	}
	if res["status"].(float64) != 201 {
		t.Fatalf("status = %v, want 201", res["status"])
	}
	if body, _ := res["body"].(string); !strings.Contains(body, `"ok":true`) {
		t.Fatalf("body 未返回: %s", out)
	}
	// curl -w 风格的 metrics:状态码/大小/耗时一行拿到,不必再跑一条 curl。
	metrics, _ := res["metrics"].(map[string]any)
	if metrics == nil {
		t.Fatalf("缺少 metrics: %s", out)
	}
	if metrics["http_code"].(float64) != 201 {
		t.Fatalf("metrics.http_code = %v, want 201", metrics["http_code"])
	}
	if metrics["size_download"].(float64) != 11 {
		t.Fatalf("metrics.size_download = %v, want 11", metrics["size_download"])
	}
	if _, ok := metrics["time_total"]; !ok {
		t.Fatalf("metrics 缺少 time_total: %s", out)
	}
}

// 批量模式:urls 一次请求多条,rows/hits/stats 结构稳定。
func TestHTTPRequestBatchURLs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Server", "nginx/1.24.0")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	out := callHTTPTool(t, NewToolSet(nil, "work#1"), map[string]any{
		"urls": []string{srv.URL + "/a", srv.URL + "/missing"}, "concurrency": 2,
	})
	var res struct {
		Mode  string           `json:"mode"`
		Rows  []map[string]any `json:"rows"`
		Hits  []map[string]any `json:"hits"`
		Stats map[string]int   `json:"stats"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("result not JSON: %v\n%s", err, out)
	}
	if res.Mode != "batch" || len(res.Rows) != 2 {
		t.Fatalf("批量结果错误: %+v", res)
	}
	if res.Stats["ok_2xx"] != 1 || res.Stats["client_4xx"] != 1 {
		t.Fatalf("stats 错误: %+v", res.Stats)
	}
	if len(res.Hits) != 1 { // 404 不进 hits
		t.Fatalf("hits 应只含非 404: %+v", res.Hits)
	}
}

// 目录枚举:paths 以 url 为基址拼接。
func TestHTTPRequestDirbPaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			w.WriteHeader(403)
		case "/api":
			w.WriteHeader(200)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	out := callHTTPTool(t, NewToolSet(nil, "work#1"), map[string]any{
		"url": srv.URL, "paths": []string{"/admin", "api", "/nope"}, "concurrency": 3,
	})
	var res struct {
		Requested int              `json:"requested"`
		Hits      []map[string]any `json:"hits"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("result not JSON: %v\n%s", err, out)
	}
	if res.Requested != 3 || len(res.Hits) != 2 { // /admin 与 /api,不含 /nope
		t.Fatalf("目录枚举结果错误: %s", out)
	}
}

// 4xx 是正常响应:工具不能把它当成错误(否则模型会以为"工具坏了"而退回 curl)。
func TestHTTPRequestTool4xxIsNormal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("blocked by waf"))
	}))
	defer srv.Close()

	out := callHTTPTool(t, NewToolSet(nil, "work#1"), map[string]any{"url": srv.URL})
	if !strings.Contains(out, `"status":403`) {
		t.Fatalf("403 应作为正常结果返回: %s", out)
	}
	if !strings.Contains(out, "blocked by waf") {
		t.Fatalf("4xx 响应体应保留: %s", out)
	}
}

// 超大响应体:落盘 + 截断预览,避免把几十 KB 正文塞进上下文。
func TestHTTPRequestToolSpillsLargeBody(t *testing.T) {
	big := strings.Repeat("A", httpInlineBodyLimit+5000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()

	dir := t.TempDir()
	ts := NewToolSet(nil, "work#1")
	ts.SetHTTPWorkDir(dir)
	out := callHTTPTool(t, ts, map[string]any{"url": srv.URL})

	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("result not JSON: %v", err)
	}
	path, _ := res["saved_to"].(string)
	if path == "" {
		t.Fatalf("超大响应体应落盘并返回 saved_to: %s", out)
	}
	if res["body_truncated"] != true {
		t.Fatalf("body_truncated 应为 true")
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Size() != int64(len(big)) {
		t.Fatalf("落盘文件不完整: err=%v size=%v want=%d", err, fi, len(big))
	}
}

// 连接失败才返回工具错误,并明确提示可以退回 curl。
func TestHTTPRequestToolConnectionFailure(t *testing.T) {
	ts := NewToolSet(nil, "work#1")
	out := callHTTPTool(t, ts, map[string]any{"url": "http://127.0.0.1:1/", "timeout_ms": 1500})
	if !strings.Contains(out, "失败") || !strings.Contains(out, "curl") {
		t.Fatalf("连接失败应提示退回 curl: %s", out)
	}
}

// 传输层瞬断(accept 后立即关闭)应被自动重试,第 3 次成功。
func TestDoHTTPRetriesTransientEOF(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var attempts int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if atomic.AddInt32(&attempts, 1) <= 2 {
					return // 前两次直接断开,模拟 TUN/代理抖动
				}
				br := bufio.NewReader(c)
				_, _ = br.ReadString('\n')
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
			}(c)
		}
	}()

	opts := hamodel.DefaultOptions()
	opts.URL = "http://" + ln.Addr().String() + "/"
	opts.Proxy = "direct"
	opts.NoAutoCookie = true
	opts.Timeout = 2 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	summary, fallback, err := doHTTP(ctx, opts)
	if err != nil {
		t.Fatalf("应重试后成功, got err=%v", err)
	}
	if fallback {
		t.Fatalf("明文 HTTP 不应标记 tls_fallback")
	}
	if summary.StatusCode != 200 {
		t.Fatalf("status=%d", summary.StatusCode)
	}
	if got := atomic.LoadInt32(&attempts); got < 3 {
		t.Fatalf("应至少尝试 3 次, got %d", got)
	}
}

func TestIsRetryableTransportError(t *testing.T) {
	yes := []error{
		io.EOF,
		errors.New("read tcp 1.2.3.4:443: connection reset by peer"),
		errors.New("write: broken pipe"),
		errors.New("dial tcp: network is unreachable"),
	}
	for _, e := range yes {
		if !isRetryableTransportError(e) {
			t.Errorf("应判定可重试: %v", e)
		}
	}
	no := []error{
		nil,
		context.Canceled,
		context.DeadlineExceeded,
		errors.New("x509: certificate signed by unknown authority"),
		errors.New("lookup nope.example: no such host"),
	}
	for _, e := range no {
		if isRetryableTransportError(e) {
			t.Errorf("不应判定可重试: %v", e)
		}
	}
}

func TestDescribeTransportErrorKeepsBothCauses(t *testing.T) {
	e := describeTransportError(io.EOF, errors.New("connection reset by peer"))
	s := e.Error()
	if !strings.Contains(s, "uTLS") || !strings.Contains(s, "标准 TLS") || !strings.Contains(s, "TUN") {
		t.Fatalf("应同时保留两段原因并给出 TUN 提示: %s", s)
	}
}
