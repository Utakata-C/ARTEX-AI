package dnsquery

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// ResolverAddr 的归一化是「自定义 DNS 服务器」能否可用的关键:IPv6 字面量自身带冒号,
// 用 strings.Contains(":") 判断端口会拼出非法地址。
func TestResolverAddr(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"8.8.8.8", "8.8.8.8:53"},
		{"8.8.8.8:5353", "8.8.8.8:5353"},
		{"::1", "[::1]:53"},
		{"[2001:db8::1]:53", "[2001:db8::1]:53"},
		{"2001:4860:4860::8888", "[2001:4860:4860::8888]:53"},
		{"10.0.0.53", "10.0.0.53:53"},
	}
	for _, c := range cases {
		if got := ResolverAddr(c.in); got != c.want {
			t.Fatalf("ResolverAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 不可达的服务器不应 panic,也不应无限期挂住(超时后返回空记录)。
func TestLookupUnreachableServer(t *testing.T) {
	r := Lookup(t.Context(), "example.invalid", "127.0.0.1:1", []string{"A"}, 1e9)
	if len(r.Records) != 0 {
		t.Fatalf("不可达服务器不应返回记录: %+v", r.Records)
	}
	if r.Name != "example.invalid" {
		t.Fatalf("Name 未回填: %+v", r)
	}
}

func TestIsFakeIP(t *testing.T) {
	for _, ip := range []string{"198.18.0.1", "198.19.255.255"} {
		if !IsFakeIP(ip) {
			t.Fatalf("%s 应识别为 fake-IP", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "198.17.0.1", "198.20.0.1", "not-an-ip"} {
		if IsFakeIP(ip) {
			t.Fatalf("%s 不应识别为 fake-IP", ip)
		}
	}
}

func TestLookupDoHJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/dns-json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		switch r.URL.Query().Get("type") {
		case "1":
			_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"example.com","type":1,"data":"203.0.113.10"}]}`))
		case "28":
			_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"example.com","type":28,"data":"2001:db8::1"}]}`))
		default:
			_, _ = w.Write([]byte(`{"Status":0,"Answer":[]}`))
		}
	}))
	defer srv.Close()

	r := LookupDoH(context.Background(), "example.com", srv.URL, []string{"A", "AAAA"}, time.Second)
	if !r.DohUsed || r.DohServer != srv.URL {
		t.Fatalf("DoH 标记未回填: %+v", r)
	}
	if got := r.Records["A"]; len(got) != 1 || got[0] != "203.0.113.10" {
		t.Fatalf("A = %v", got)
	}
	if got := r.Records["AAAA"]; len(got) != 1 || got[0] != "2001:db8::1" {
		t.Fatalf("AAAA = %v", got)
	}
}
