// Package dnsquery is the engine behind the dns_lookup tool: resolve several
// names across record types in one call, compactly.
//
// 为什么需要:worker 此前用 Resolve-DnsName / nslookup(task 5 实测 11 次),输出是
// PowerShell 的冗长对象,而且一次只能问一种记录类型。DNS 是子域枚举的基础动作,
// 值得做成内置工具。
package dnsquery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Types lists the supported record types.
var Types = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV"}

const DefaultDoH = "https://cloudflare-dns.com/dns-query"

// Result is one name's records, keyed by type.
type Result struct {
	Name      string              `json:"name"`
	Records   map[string][]string `json:"records"`
	Error     string              `json:"error,omitempty"`
	FakeIP    bool                `json:"fake_ip,omitempty"` // 198.18.0.0/15 (TUN fake-IP)
	DohUsed   bool                `json:"doh_used,omitempty"`
	DohServer string              `json:"doh_server,omitempty"`
	Warnings  []string            `json:"warnings,omitempty"`
}

// IsFakeIP reports whether host is in the common Clash/Mihomo TUN fake-IP range.
func IsFakeIP(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	_, ipnet, _ := net.ParseCIDR("198.18.0.0/15")
	return ipnet.Contains(ip)
}

func markFakeIP(res *Result) {
	for _, typ := range []string{"A", "AAAA"} {
		for _, v := range res.Records[typ] {
			if IsFakeIP(v) {
				res.FakeIP = true
				res.Warnings = append(res.Warnings, "解析结果落在 198.18.0.0/15（常见 TUN fake-IP），该地址不代表真实源站；已尝试 DoH 回退")
				return
			}
		}
	}
}

// Lookup resolves every requested type for one name. server is "ip[:port]"
// (empty = system resolver). Errors on one type do not abort the others — a
// missing MX is normal, not a failure.
func Lookup(ctx context.Context, name, server string, types []string, timeout time.Duration) Result {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if len(types) == 0 {
		types = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS"}
	}
	r := net.Resolver{PreferGo: true}
	if addr := ResolverAddr(server); addr != "" {
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			// network 由 net.Resolver 决定:普通查询是 "udp",响应被截断时它会改要
			// "tcp"。硬编码 udp 会在该走 TCP 时拨错协议(大 TXT 记录等直接失败)。
			if network != "tcp" && network != "udp" {
				network = "udp"
			}
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, addr)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, timeout*time.Duration(len(types)))
	defer cancel()
	res := Result{Name: name, Records: map[string][]string{}}
	for _, t := range types {
		vals, err := lookupOne(cctx, &r, name, strings.ToUpper(strings.TrimSpace(t)))
		if err != nil {
			continue
		}
		if len(vals) > 0 {
			sort.Strings(vals)
			res.Records[strings.ToUpper(strings.TrimSpace(t))] = vals
		}
	}
	markFakeIP(&res)
	return res
}

// ResolverAddr 把用户给的 DNS 服务器归一成可拨号地址:
//
//	"8.8.8.8"        → "8.8.8.8:53"
//	"8.8.8.8:5353"   → "8.8.8.8:5353"
//	"::1"            → "[::1]:53"        (裸 IPv6 字面量)
//	"[2001:db8::1]:53" → "[2001:db8::1]:53"
//
// 不用 strings.Contains(":") 判断端口:IPv6 字面量本身就含冒号,那样会把它误判成
// "已带端口"从而拼出非法地址。
func ResolverAddr(server string) string {
	s := strings.TrimSpace(server)
	if s == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(s); err == nil && host != "" && port != "" {
		return net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(strings.Trim(s, "[]"), "53")
}

func lookupOne(ctx context.Context, r *net.Resolver, name, typ string) ([]string, error) {
	switch typ {
	case "A", "AAAA":
		ips, err := r.LookupHost(ctx, name)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, ip := range ips {
			is4 := strings.Contains(ip, ".")
			if (typ == "A") == is4 {
				out = append(out, ip)
			}
		}
		return out, nil
	case "CNAME":
		c, err := r.LookupCNAME(ctx, name)
		if err != nil {
			return nil, err
		}
		return []string{strings.TrimSuffix(c, ".")}, nil
	case "MX":
		mx, err := r.LookupMX(ctx, name)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, m := range mx {
			out = append(out, strings.TrimSuffix(m.Host, "."))
		}
		return out, nil
	case "TXT":
		return r.LookupTXT(ctx, name)
	case "NS":
		ns, err := r.LookupNS(ctx, name)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, n := range ns {
			out = append(out, strings.TrimSuffix(n.Host, "."))
		}
		return out, nil
	case "SRV":
		_, srv, err := r.LookupSRV(ctx, "", "", name)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, s := range srv {
			out = append(out, strings.TrimSuffix(s.Target, "."))
		}
		return out, nil
	}
	return nil, nil
}

// dohTypeCode maps record types to the DNS wire type used by the DoH JSON API.
var dohTypeCode = map[string]int{
	"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
}

// LookupDoH resolves records over DNS-over-HTTPS (RFC 8484 JSON API). It is
// used as a fallback when a local TUN returns fake-IP answers or hijacks UDP/53.
// dohURL empty uses Cloudflare; any provider implementing the JSON API works.
func LookupDoH(ctx context.Context, name, dohURL string, types []string, timeout time.Duration) Result {
	res := Result{Name: name, Records: map[string][]string{}, DohUsed: true}
	dohURL = strings.TrimSpace(dohURL)
	if dohURL == "" {
		dohURL = DefaultDoH
	}
	res.DohServer = dohURL
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if len(types) == 0 {
		types = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS"}
	}
	client := &http.Client{Timeout: timeout}
	for _, typ := range types {
		typ = strings.ToUpper(strings.TrimSpace(typ))
		code, ok := dohTypeCode[typ]
		if !ok {
			continue
		}
		q := url.Values{}
		q.Set("name", name)
		q.Set("type", strconv.Itoa(code))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, dohURL+"?"+q.Encode(), nil)
		if err != nil {
			res.Error = err.Error()
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := client.Do(req)
		if err != nil {
			res.Error = err.Error()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			res.Error = fmt.Sprintf("DoH HTTP %d", resp.StatusCode)
			continue
		}
		var parsed struct {
			Status int `json:"Status"`
			Answer []struct {
				Name string `json:"name"`
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			res.Error = "DoH 响应解析失败: " + err.Error()
			continue
		}
		if parsed.Status != 0 {
			continue // NXDOMAIN / SERVERFAIL: 该类型没有记录,不视为整体失败
		}
		vals := make([]string, 0, len(parsed.Answer))
		for _, a := range parsed.Answer {
			if a.Type != code {
				continue
			}
			data := strings.TrimSpace(a.Data)
			switch typ {
			case "MX":
				if f := strings.Fields(data); len(f) > 0 {
					data = strings.TrimSuffix(f[len(f)-1], ".")
				}
			case "SRV":
				if f := strings.Fields(data); len(f) > 0 {
					data = strings.TrimSuffix(f[len(f)-1], ".")
				}
			default:
				data = strings.TrimSuffix(data, ".")
			}
			if data != "" {
				vals = append(vals, data)
			}
		}
		if len(vals) > 0 {
			sort.Strings(vals)
			res.Records[typ] = vals
		}
	}
	markFakeIP(&res)
	return res
}
