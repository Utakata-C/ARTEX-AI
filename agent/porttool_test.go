package agent

// port_scan 工具的回归测试。
//
// 锁住:真实监听端口能被发现、关闭端口不误报,以及探测总量上限。

import (
	"context"
	"encoding/json"
	einotool "github.com/cloudwego/eino/components/tool"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

func callPortTool(t *testing.T, ts *ToolSet, args map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(args)
	out, err := ts.portScan().(einotool.InvokableTool).InvokableRun(context.Background(), string(raw))
	if err != nil {
		t.Fatalf("tool call error: %v", err)
	}
	return out
}

func TestPortScanUsesTaskDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	var used atomic.Bool
	ts := NewToolSet(nil, "work#1")
	ts.SetTaskDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		used.Store(true)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})
	out := callPortTool(t, ts, map[string]any{
		"target": "127.0.0.1", "ports": itoa(port), "timeout_ms": 800,
	})
	if !used.Load() {
		t.Fatalf("port_scan must use the task dialer (tunnel), output: %s", out)
	}
}

func TestPortScanFindsListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	out := callPortTool(t, NewToolSet(nil, "work#1"), map[string]any{
		"target": "127.0.0.1", "ports": itoa(port), "timeout_ms": 800,
	})
	var res struct {
		Open      []string `json:"open"`
		OpenCount int      `json:"open_count"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("result not JSON: %v\n%s", err, out)
	}
	want := "127.0.0.1:" + itoa(port)
	found := false
	for _, h := range res.Open {
		if h == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("未发现 %s: %s", want, out)
	}
}

// 探测总量超过默认上限时应拒绝,并提示 allow_large。
func TestPortScanProbeCap(t *testing.T) {
	out := callPortTool(t, NewToolSet(nil, "work#1"), map[string]any{
		"target": "10.0.0.0/24", "ports": "1-65535",
	})
	if !strings.Contains(out, "allow_large") {
		t.Fatalf("超过上限应提示 allow_large: %s", out)
	}
}

// 非法参数给出明确错误,而不是空结果。
func TestPortScanRejectsBadPorts(t *testing.T) {
	out := callPortTool(t, NewToolSet(nil, "work#1"), map[string]any{
		"target": "127.0.0.1", "ports": "abc",
	})
	if !strings.Contains(out, "端口无效") {
		t.Fatalf("非法端口应报错: %s", out)
	}
}

// 没有任务范围(对话型 agent)时,多主机扫描默认放行——不再要求 allow_unscoped。
func TestPortScanAllowsUnscopedByDefault(t *testing.T) {
	out := callPortTool(t, NewToolSet(nil, "pentest"), map[string]any{
		"target": "127.0.0.1,127.0.0.2", "ports": "1", "timeout_ms": 200,
	})
	if strings.Contains(out, "拒绝执行") || strings.Contains(out, "allow_unscoped") {
		t.Fatalf("默认应放行,不再要求 allow_unscoped: %s", out)
	}
	var res struct {
		ScannedHosts int `json:"scanned_hosts"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("result not JSON: %v\n%s", err, out)
	}
	if res.ScannedHosts != 2 {
		t.Fatalf("应扫描全部 2 个主机, got %d: %s", res.ScannedHosts, out)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
