package agent

import (
	"encoding/json"
	"net"
	"net/url"
	"strings"

	"github.com/jaykwok/artex/db"
)

// multiTargetIsolationRule 是多目标任务的【目标独立性契约】。代码固定尾：追加到
// goals / planner / worker 三类提示词，DB 正文改不掉。任务创建时提交的多个目标
// （多个企业的主域名）只是被同一个人放进同一个任务，**彼此之间默认没有任何关联**；
// 平台必须按「各自为战」处理，而不是把它们当成一个资产族来串联。
const multiTargetIsolationRule = `

**多目标独立性（不可编辑）**
- 本任务清单里的每一个目标都是【彼此独立的作业对象】：它们通常来自不同企业/不同租户，只是被一次性提交到同一个任务里。**目标之间默认没有任何关联**，必须各自为战。
- 禁止跨目标（这是硬红线）：
  · 不得把一个目标的域名/资产/IP/端口/凭据/token/JWT/cookie/密钥/会话/数据库内容，当作另一个目标的前提、跳板、证据或验收依据；
  · 不得因为目标 A 有某漏洞/某框架/某 token 机制，就推断目标 B 也有同类问题；
  · 不得生成跨目标的组合利用链（"用 A 得到的 token 打 B""用 A 泄露的凭据登录 B"）；
  · 意图、事实、结论必须能归属到**某一个**目标，不得写成"这批目标/这些站点"的聚合结论。
- 唯一例外：有【已登记的归属证据】证明两个目标同属一个实体（同一企业 / 同一代码族 / 同一租户），且该关联已由用户声明或系统归属登记（置信度 ≥70%）。没有这种证据，一律按无关处理。
- 目标内部允许共享：同一个目标（同一企业）的多个子域/资产之间，token 机制、签名方案、JWT 格式、代码族结论应当复用，避免每个子域重新逆向一遍。
- 串行推进：一次只聚焦一个目标（态势里的 multi_target.focus）。焦点目标 met 或用 close_target 关闭后，才切换到下一个未完成目标；不要同时铺开多个目标的意图，也不要为一个目标的成功去"顺带"推进另一个目标。`

// multiTargetFocusRule 是多目标任务的资源分配纪律（只追加到 planner）：目标内部
// 深度优先、按攻击面分级，而不是把"测了多少资产"当 KPI 铺量。
const multiTargetFocusRule = `

**多目标任务的分级与收敛（不可编辑）**
- 单个目标内部，先按攻击面类型给资产排优先级：活跃生产 API/数据面 > 管理面/后台 > SIT/staging > 前端壳 > 纯静态门户/APK 分发页。预算压在最高价值资产上，深度优先打穿一条链，再用剩余预算补其它面。
- 壳层资产（纯静态门户、APK 下载页、前端壳）只做 1–2 次快速指纹；确认没有数据面/认证面后，用 record_fact 记一条 chain_dead(scope=family) 并跳过，不要为了拉平 coverage 反复探测。已判 chain_dead=family 的同类壳层不再重复派意图。
- 同一目标内部鼓励"跨资产组合链"意图（如 A 站点拿到的 token × 同企业 B 后台的越权面）：在意图 summary 里写清串联了哪些资产、期望的跨资产利用是什么。跨目标的组合链一律禁止。
- 同一目标内部可以批量纳入范围（同一企业/同一代码族的域名）；不同目标的域名绝不能批量纳入同一个范围，也不要用 add_company_scope 把无关企业合并。
- coverage 是下限参考，不是收敛 KPI：不要把"测满 N 个资产"当成目标，价值最高的洞通常来自少数被深挖的资产。`

// intentTargetOf 读取意图 payload 里的 target（多目标任务由 add_intent 写入）。
func intentTargetOf(payload []byte) string {
	var p struct {
		Target string `json:"target"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return ""
	}
	return strings.TrimSpace(p.Target)
}

// mtNormalizeTarget 归一化目标/主机：小写、去空白、去尾部点。CIDR/IP 原样保留。
func mtNormalizeTarget(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// mtTargetContainsHost 判断 host 是否属于 target（根域含子域、IP 精确、CIDR 包含）。
func mtTargetContainsHost(target, host string) bool {
	t := mtNormalizeTarget(target)
	h := mtNormalizeTarget(host)
	if t == "" || h == "" {
		return false
	}
	if t == h {
		return true
	}
	if _, _, err := net.ParseCIDR(t); err == nil {
		ip := net.ParseIP(h)
		if ip == nil {
			return false
		}
		_, n, err := net.ParseCIDR(t)
		return err == nil && n.Contains(ip)
	}
	if net.ParseIP(t) != nil {
		return false
	}
	return strings.HasSuffix(h, "."+t)
}

// mtMatchTarget 返回 targets 里第一个包含 host 的目标（保留原始写法）。
func mtMatchTarget(targets []string, host string) string {
	for _, tg := range targets {
		if mtTargetContainsHost(tg, host) {
			return tg
		}
	}
	return ""
}

// mtAssetHosts 收集一个资产可用于归属判断的主机名/IP。
func mtAssetHosts(a *db.Asset) []string {
	if a == nil {
		return nil
	}
	var hosts []string
	if a.Domain != "" {
		hosts = append(hosts, a.Domain)
	}
	if a.RootDomain != "" {
		hosts = append(hosts, a.RootDomain)
	}
	if a.IP != "" {
		hosts = append(hosts, a.IP)
	}
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil && u.Hostname() != "" {
			hosts = append(hosts, u.Hostname())
		}
	}
	return hosts
}

// mtAssetTarget 返回资产归属的目标（不在清单内返回空）。
func mtAssetTarget(targets []string, a *db.Asset) string {
	for _, h := range mtAssetHosts(a) {
		if tg := mtMatchTarget(targets, h); tg != "" {
			return tg
		}
	}
	return ""
}

// mtTargetInList 判断 target 是否就是清单里的某一项（归一化比较）。
func mtTargetInList(targets []string, target string) (string, bool) {
	t := mtNormalizeTarget(target)
	if t == "" {
		return "", false
	}
	for _, tg := range targets {
		if mtNormalizeTarget(tg) == t {
			return tg, true
		}
	}
	return "", false
}

// mtResolveAssetTargets 把一组资产 id 归属到目标。返回去重后的目标集合；
// 有资产无法归属时返回 ok=false（多目标模式下无法归属 = 跨目标/越界）。
func mtResolveAssetTargets(targets []string, assets []*db.Asset) (resolved []string, ok bool) {
	seen := map[string]bool{}
	for _, a := range assets {
		tg := mtAssetTarget(targets, a)
		if tg == "" {
			return nil, false
		}
		k := mtNormalizeTarget(tg)
		if !seen[k] {
			seen[k] = true
			resolved = append(resolved, tg)
		}
	}
	return resolved, true
}

// multiTargetOverview 汇总多目标任务的逐目标进度：goal 状态、本任务范围内的资产数，
// 以及"焦点目标"（按用户提交顺序，第一个未 met / 未关闭的目标）。
func (t *ToolSet) multiTargetOverview() map[string]any {
	if t == nil || t.ts == nil || len(t.taskTargets) == 0 {
		return nil
	}
	goalStates := map[string]string{}
	if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil {
		for _, g := range goals {
			var p struct {
				Target string `json:"target"`
			}
			_ = json.Unmarshal(g.Payload, &p)
			if k := mtNormalizeTarget(p.Target); k != "" {
				goalStates[k] = g.State
			}
		}
	}
	hostCount := map[string]int{}
	if t.as != nil && t.taskID > 0 {
		if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
			for _, h := range hosts {
				if tg := mtMatchTarget(t.taskTargets, h); tg != "" {
					hostCount[mtNormalizeTarget(tg)]++
				}
			}
		}
	}
	rows := make([]map[string]any, 0, len(t.taskTargets))
	focus := ""
	for _, tg := range t.taskTargets {
		k := mtNormalizeTarget(tg)
		state := goalStates[k]
		if state == "" {
			state = "unknown"
		}
		rows = append(rows, map[string]any{"target": tg, "goal_state": state, "assets": hostCount[k]})
		if focus == "" && state != "met" && state != "abandoned" {
			focus = tg
		}
	}
	out := map[string]any{"mode": "independent", "targets": rows}
	if focus != "" {
		out["focus"] = focus
	}
	return out
}
