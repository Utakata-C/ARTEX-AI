package agent

// dns_lookup 工具外壳(2026-11)。引擎在 localtools/pkg/dnsquery。
//
// 替代 Resolve-DnsName / nslookup:一次调用同名多记录类型,紧凑 JSON,支持指定
// DNS 服务器(内网侦察常需要问内网 DNS)。

import (
	"context"
	"encoding/json"
	einotool "github.com/cloudwego/eino/components/tool"
	"strings"
	"time"

	"localtools/pkg/dnsquery"
)

type dnsLookupArgs struct {
	Name    string   `json:"name"`
	Names   []string `json:"names"`
	Types   []string `json:"types"`
	Server  string   `json:"server"`
	Servers []string `json:"servers"`
	Doh     string   `json:"doh"`
	AutoDoh *bool    `json:"auto_doh"`
}

func (t *ToolSet) dnsLookup() einotool.BaseTool {
	return readTool("dns_lookup",
		"批量 DNS 解析(替代 Resolve-DnsName/nslookup)。支持 A/AAAA/CNAME/MX/TXT/NS/SRV,一次调用可查多个域名与多种记录。\n"+
			"返回 {results:[{name,records:{A:[...],MX:[...]}}]};某类型不存在不算失败(缺 MX 很正常)。\n"+
			"可传 server 指定 DNS 服务器(如内网 DNS 10.0.0.53)。",
		obj(map[string]any{
			"name":   str("单个域名"),
			"names":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "多个域名(与 name 二选一)"},
			"types":  map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": dnsquery.Types}, "description": "记录类型,默认 A/AAAA/CNAME/MX/TXT/NS"},
			"server": str("可选 DNS 服务器 ip[:port](支持 IPv6 字面量),默认系统解析器"),
			"servers": map[string]any{"type": "array", "items": map[string]any{"type": "string"},
				"description": "多个 DNS 服务器,按序尝试,前一个查不到记录就换下一个(内网侦察常用:先内网 DNS,再公网)"},
			"auto_doh": map[string]any{"type": "boolean", "description": "检测到 198.18.0.0/15 fake-IP 或 UDP/TCP 无记录时自动回退 DoH,默认 true"},
			"doh":      str("DoH 端点(RFC 8484 JSON API),默认 https://cloudflare-dns.com/dns-query"),
		}),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a dnsLookupArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("dns_lookup 参数解析失败: " + err.Error()), nil
			}
			var names []string
			if s := strings.TrimSpace(a.Name); s != "" {
				names = append(names, s)
			}
			for _, n := range a.Names {
				if s := strings.TrimSpace(n); s != "" {
					names = append(names, s)
				}
			}
			if len(names) == 0 {
				return toolErrorf("dns_lookup 需要 name 或 names"), nil
			}
			if len(names) > 50 {
				names = names[:50]
			}
			// 服务器按序回退:内网侦察常需要"先问内网 DNS,查不到再问公网"。
			servers := make([]string, 0, len(a.Servers)+1)
			if s := strings.TrimSpace(a.Server); s != "" {
				servers = append(servers, s)
			}
			for _, s := range a.Servers {
				if v := strings.TrimSpace(s); v != "" {
					servers = append(servers, v)
				}
			}
			if len(servers) == 0 {
				servers = []string{""} // 空串 = 系统解析器
			}
			autoDoh := a.AutoDoh == nil || *a.AutoDoh
			dohURL := strings.TrimSpace(a.Doh)
			if dohURL == "" {
				dohURL = dnsquery.DefaultDoH
			}
			results := make([]dnsquery.Result, 0, len(names))
			for _, n := range names {
				var r dnsquery.Result
				for _, srv := range servers {
					r = dnsquery.Lookup(ctx, n, srv, a.Types, 0)
					if len(r.Records) > 0 {
						break
					}
				}
				// 本地 TUN 常把 UDP/53 劫持成 198.18.0.0/15 fake-IP；这种结果不能
				// 当成真实源站。DNS 无记录时也值得用 DoH 复核。
				if autoDoh && (r.FakeIP || len(r.Records) == 0) {
					doh := dnsquery.LookupDoH(ctx, n, dohURL, a.Types, 5*time.Second)
					if len(doh.Records) > 0 {
						for typ, vals := range doh.Records {
							if len(vals) == 0 {
								continue
							}
							if typ == "A" || typ == "AAAA" || len(r.Records[typ]) == 0 {
								r.Records[typ] = vals
							}
						}
						r.DohUsed = true
						r.DohServer = dohURL
						if r.FakeIP {
							r.Warnings = append(r.Warnings, "UDP/53 返回 fake-IP，已用 DoH 覆盖 A/AAAA")
						}
					} else if r.FakeIP {
						r.Warnings = append(r.Warnings, "UDP/53 返回 fake-IP，DoH 回退也没有拿到记录；结果可能不可信")
					}
				} else if r.FakeIP {
					r.Warnings = append(r.Warnings, "解析结果落在 198.18.0.0/15（常见 TUN fake-IP），结果可能不可信；可开启 auto_doh 或传 doh 复核")
				}
				results = append(results, r)
			}
			b, _ := json.Marshal(map[string]any{"count": len(results), "results": results})
			return toolText(string(b)), nil
		})
}
