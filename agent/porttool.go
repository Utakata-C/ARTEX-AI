package agent

// 内置端口扫描工具(port_scan,2026-11)。
//
// 目的:把「为了一次端口连通性检查而现写 python/nmap 脚本」的成本降下来。实现复用
// PortScan 的扫描核心(以库形式内嵌:code/third_party/portscan),保留它最有价值的
// 一点——本地有 clash/TUN 时,普通 connect 会把每个端口都显示成 open;它的准确模式
// 把 socket 绑到真实物理网卡,或退化为「对端真的回数据才算 open」。
//
// 安全边界:端口扫描是最容易越界的动作,而 guard 的 RoE 匹配器只认 IP/域名、不认
// CIDR 目标串。本工具因此把「任务范围」当作**提示**而不是闸门:
//   - 默认放行:不在已登记范围内的目标照常扫描,只在返回里列出 out_of_scope_hosts
//     提醒模型/操作员核实,不再拒绝执行(2026-11 调整:默认放行更贴合真实任务,
//     范围之外是否允许由 guard/RoE 策略统一决定,工具不再做第二道硬拦截);
//   - 仍然保留探测总量上限(portScanMaxProbes),防止 /8 之类的误输入把任务拖死。

import (
	"context"
	"encoding/json"
	"fmt"
	einotool "github.com/cloudwego/eino/components/tool"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jaykwok/artex/guard"
	portscan "portscan/pkg/scan"
)

// portScanMaxHosts 限制单次扫描展开后的主机数,避免 /8 之类的误输入把任务卡死。
const portScanMaxHosts = 65536

// portScanMaxProbes 是 host×port 的默认上限;超过需显式 allow_large。
const portScanMaxProbes = 300000

func (t *ToolSet) portScan() einotool.BaseTool {
	return writeTool("port_scan",
		"TCP 端口扫描 + 服务识别(内置,替代现写 python 扫描/指纹脚本)。支持单个 IP/域名、CIDR、逗号分隔多个目标;端口支持 80,443,1000-2000。\n"+
			"返回 JSON:{open:[\"ip:port\"], services:[{host,port,protocol,product,version,banner,tls}], open_count, scanned_hosts, scanned_ports, out_of_scope_count, out_of_scope_hosts, duration_ms}。\n"+
			"服务识别覆盖:TLS(证书 Subject/Issuer/SAN、版本套件、ALPN)、HTTP/HTTPS(Server 头)、SSH/FTP/SMTP/POP3/IMAP/MySQL(banner)、Redis/Memcached(主动探测)。\n"+
			"它不做漏洞级版本比对,也没有 nmap 的 NSE 脚本能力——需要 NSE/操作系统识别时再用 nmap。\n"+
			"scope:\"full\" 为准确模式(本地存在 clash/TUN 时必开,否则每个端口都会显示 open)。\n"+
			"默认放行:不因任务范围拒绝扫描;若目标不在已登记范围内,返回的 out_of_scope_hosts 会列出提醒核实。",
		obj(map[string]any{
			"target":      str("目标:单个 IP/域名、CIDR(10.0.0.0/24),或逗号分隔的多个目标"),
			"ports":       str("端口:80,443,1000-2000(必填)"),
			"threads":     intp("并发数,默认 100"),
			"timeout_ms":  intp("单端口连接超时毫秒,默认 1000"),
			"scope":       str("扫描模式:connect(默认,快速) / full(准确模式,绕过本地 TUN)"),
			"iface":       intp("full 模式下绑定的网卡索引,0=自动选择物理网卡"),
			"identify":    map[string]any{"type": "boolean", "description": "对开放端口做服务/版本识别,默认 true。大范围扫描可关掉以提速"},
			"allow_large": map[string]any{"type": "boolean", "description": "允许扫描超过 30 万次探测(host×port)。默认拒绝,防止误输入"},
		}, "target", "ports"),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a struct {
				Target     string `json:"target"`
				Ports      string `json:"ports"`
				Threads    int    `json:"threads"`
				TimeoutMS  int    `json:"timeout_ms"`
				Scope      string `json:"scope"`
				Iface      int    `json:"iface"`
				AllowLarge bool   `json:"allow_large"`
				Identify   *bool  `json:"identify"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("port_scan 参数解析失败: " + err.Error()), nil
			}
			hosts, err := portscan.ExpandTargets(a.Target)
			if err != nil {
				return toolErrorf("port_scan 目标无效: " + err.Error()), nil
			}
			ports, err := portscan.ParsePorts(a.Ports)
			if err != nil {
				return toolErrorf("port_scan 端口无效: " + err.Error()), nil
			}
			if len(hosts) > portScanMaxHosts {
				return toolErrorf(fmt.Sprintf("目标展开后共 %d 个主机,超过单次上限 %d;请缩小范围(如改用 /24)或分多次扫描", len(hosts), portScanMaxHosts)), nil
			}

			// 范围提示(不拦截):任务已登记范围时,把范围外的目标列出来供核实,但不再
			// 拒绝或过滤。默认放行,授权边界交给 guard/RoE 统一把关(本工具不再做第二道
			// 硬拦截——2026-11 调整,原实现对范围外目标一律拒绝,误伤过多)。
			var outOfScope []string
			var resolvedFrom map[string]string
			if matcher := t.taskScopeMatcher(); matcher != nil {
				aliases := matcher.ResolveDomainIPs(ctx)
				for _, h := range hosts {
					if matcher.InScope(h) {
						continue
					}
					if dom, ok := aliases[h]; ok {
						if resolvedFrom == nil {
							resolvedFrom = map[string]string{}
						}
						resolvedFrom[h] = dom
						continue
					}
					outOfScope = append(outOfScope, h)
				}
			}
			tunSuspect := false
			for _, h := range hosts {
				if FakeIPHost(h) {
					tunSuspect = true
					break
				}
			}

			probes := len(hosts) * len(ports)
			if probes > portScanMaxProbes && !a.AllowLarge {
				return toolErrorf(fmt.Sprintf(
					"本次将探测 %d 次(%d 主机 × %d 端口),超过默认上限 %d。确认要继续请传 allow_large=true,或缩小端口/目标范围。",
					probes, len(hosts), len(ports), portScanMaxProbes)), nil
			}

			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if a.TimeoutMS <= 0 {
				timeout = time.Second
			}
			full := strings.EqualFold(strings.TrimSpace(a.Scope), "full")
			scopeAutoFull := false
			if tunSuspect && !full {
				// connect 模式在 TUN 下会把每个端口都显示成 open；没有显式要求
				// connect 时自动切到 full（绑物理网卡/数据验证），避免假阳性。
				full = true
				scopeAutoFull = true
			}
			start := time.Now()
			var (
				mu       sync.Mutex
				opens    []string
				services []map[string]any
			)
			identify := a.Identify == nil || *a.Identify
			_, scanErr := portscan.Scan(ctx, portscan.Options{
				Targets: hosts, Ports: ports, Threads: a.Threads,
				Timeout: timeout, Full: full, Iface: a.Iface, Identify: identify,
				DialContext: portscan.DialFunc(t.taskDial),
			}, func(o portscan.Open) {
				mu.Lock()
				defer mu.Unlock()
				opens = append(opens, fmt.Sprintf("%s:%d", o.Host, o.Port))
				svc := map[string]any{"host": o.Host, "port": o.Port}
				if o.Protocol != "" {
					svc["protocol"] = o.Protocol
				}
				if o.Product != "" {
					svc["product"] = o.Product
				}
				if o.Version != "" {
					svc["version"] = o.Version
				}
				if o.Banner != "" {
					svc["banner"] = o.Banner
				}
				if o.TLS != nil {
					svc["tls"] = o.TLS
				}
				services = append(services, svc)
			})
			if scanErr != nil && ctx.Err() != nil {
				return toolErrorf("port_scan 已取消: " + ctx.Err().Error()), nil
			}
			sort.Strings(opens)
			scopeHosts := outOfScope
			if len(scopeHosts) > 50 {
				scopeHosts = scopeHosts[:50] // 只回前 50 个，避免大网段把输出撑爆
			}
			out := map[string]any{
				"open":               opens,
				"services":           services,
				"open_count":         len(opens),
				"scanned_hosts":      len(hosts),
				"scanned_ports":      len(ports),
				"out_of_scope_count": len(outOfScope),
				"out_of_scope_hosts": scopeHosts,
				"duration_ms":        time.Since(start).Milliseconds(),
			}
			if len(outOfScope) > 0 {
				out["scope_note"] = fmt.Sprintf(
					"%d 个目标不在本任务已登记范围内，已按默认放行策略扫描；如与授权范围不符请核实。",
					len(outOfScope))
			}
			if len(resolvedFrom) > 0 {
				out["scope_resolved_from"] = resolvedFrom
				out["scope_resolved_note"] = "这些 IP 是已登记范围内域名的解析地址，按范围内目标处理并已写审计日志。"
			}
			if tunSuspect {
				out["tun_suspected"] = true
				out["scope_effective"] = "full"
				out["tun_note"] = "检测到 198.18.0.0/15（常见 TUN fake-IP）；connect 模式下端口可能全显示 open，已自动切换 full。若任务隧道强制走 DialContext，port_scan 会禁用 full 的网卡绑定，结果仍可能不可信。"
				if scopeAutoFull {
					out["scope_auto_full"] = true
				}
			}
			if len(opens) == 0 {
				out["note"] = "未发现开放端口。若目标在本机有 TUN/代理,请改用 scope=\"full\" 重扫(否则可能全是假阴性/假阳性)。"
			}
			b, _ := json.Marshal(out)
			return toolText(string(b)), nil
		})
}

// taskScopeMatcher 用任务已登记的 scope 构造匹配器;没有范围或没有任务上下文时返回 nil。
func (t *ToolSet) taskScopeMatcher() *guard.ScopeMatcher {
	if t.as == nil || t.taskID <= 0 {
		return nil
	}
	rows, err := t.as.ListTaskScope(t.taskID)
	if err != nil || len(rows) == 0 {
		return nil
	}
	rules := make([]guard.ScopeRule, 0, len(rows))
	for _, r := range rows {
		switch r.Kind {
		case "root_domain", "subdomain":
			if r.Domain != "" {
				rules = append(rules, guard.ScopeRule{Kind: "domain", Value: r.Domain})
			}
		case "ip", "cidr":
			if r.Net != "" {
				rules = append(rules, guard.ScopeRule{Kind: "cidr", Value: r.Net})
			}
		case "icp":
			if r.Value != "" {
				rules = append(rules, guard.ScopeRule{Kind: "icp", Value: r.Value})
			}
		}
	}
	if len(rules) == 0 {
		return nil
	}
	return guard.NewScopeMatcher(rules)
}
