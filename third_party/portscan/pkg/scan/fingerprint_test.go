package scan

// 服务识别(指纹)的回归测试。
//
// 覆盖四类识别路径:
//   - 服务端先发 banner(SSH)
//   - 主动 HTTP 探针(Server 头 → 产品/版本)
//   - 主动 Redis 探针(PING + INFO)
//   - TLS 握手(证书 + ALPN → https)
// 另测产品/版本切分这个纯函数。

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func portOf(t *testing.T, u string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(u, "http://"), "https://"))
	if err != nil {
		t.Fatalf("split %s: %v", u, err)
	}
	p, _ := strconv.Atoi(portStr)
	return host, p
}

func TestIdentifySSHBanner(t *testing.T) {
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
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
			_ = c.Close()
		}
	}()
	host, port := portOf(t, ln.Addr().String())
	got := Identify(context.Background(), host, port, 300*time.Millisecond, nil)
	if got.Protocol != "ssh" {
		t.Fatalf("protocol=%q want ssh (banner=%q)", got.Protocol, got.Banner)
	}
	if got.Product != "OpenSSH" || got.Version != "9.6p1" {
		t.Fatalf("product/version = %q/%q, want OpenSSH/9.6p1", got.Product, got.Version)
	}
}

func TestIdentifyHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	host, port := portOf(t, srv.URL)
	got := Identify(context.Background(), host, port, 300*time.Millisecond, nil)
	if got.Protocol != "http" {
		t.Fatalf("protocol=%q want http", got.Protocol)
	}
	if got.Product != "nginx" || got.Version != "1.24.0" {
		t.Fatalf("product/version = %q/%q, want nginx/1.24.0", got.Product, got.Version)
	}
}

func TestIdentifyRedis(t *testing.T) {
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
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					line := strings.TrimSpace(string(buf[:n]))
					switch {
					case strings.HasPrefix(line, "PING"):
						_, _ = c.Write([]byte("+PONG\r\n"))
					case strings.HasPrefix(line, "INFO"):
						_, _ = c.Write([]byte("$40\r\n# Server\r\nredis_version:7.2.4\r\n\r\n"))
					}
				}
			}(c)
		}
	}()
	host, port := portOf(t, ln.Addr().String())
	got := Identify(context.Background(), host, port, 300*time.Millisecond, nil)
	if got.Protocol != "redis" {
		t.Fatalf("protocol=%q want redis (banner=%q)", got.Protocol, got.Banner)
	}
	if got.Version != "7.2.4" {
		t.Fatalf("version=%q want 7.2.4", got.Version)
	}
}

func TestIdentifyTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	host, port := portOf(t, srv.URL)
	got := Identify(context.Background(), host, port, 500*time.Millisecond, nil)
	if got.TLS == nil {
		t.Fatalf("未取到 TLS 信息: %+v", got)
	}
	if got.Protocol != "https" && got.Protocol != "tls" {
		t.Fatalf("protocol=%q want https/tls", got.Protocol)
	}
	if got.TLS.Version == "" || got.TLS.Cipher == "" {
		t.Fatalf("TLS 版本/套件为空: %+v", got.TLS)
	}
}

func TestSplitProductVersion(t *testing.T) {
	cases := []struct{ in, product, version string }{
		{"OpenSSH_9.6p1", "OpenSSH", "9.6p1"},
		{"nginx/1.24.0", "nginx", "1.24.0"},
		{"220 ProFTPD 1.3.5e Server", "ProFTPD", "1.3.5e"},
		{"Apache/2.4.58 (Ubuntu)", "Apache", "2.4.58"},
	}
	for _, c := range cases {
		p, v := splitProductVersion(c.in)
		if p != c.product || v != c.version {
			t.Fatalf("splitProductVersion(%q) = %q/%q, want %q/%q", c.in, p, v, c.product, c.version)
		}
	}
}
