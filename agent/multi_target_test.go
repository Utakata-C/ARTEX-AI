package agent

import (
	"strings"
	"testing"

	"github.com/jaykwok/artex/db"
)

func TestMultiTargetHostContainment(t *testing.T) {
	cases := []struct {
		target, host string
		want         bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "API.Example.com", true},
		{"example.com", "notexample.com", false},
		{"example.com", "example.com.evil.net", false},
		{"10.0.0.0/24", "10.0.0.9", true},
		{"10.0.0.0/24", "10.0.1.9", false},
		{"9.9.9.9", "9.9.9.9", true},
		{"9.9.9.9", "9.9.9.10", false},
		{"", "example.com", false},
	}
	for _, c := range cases {
		if got := mtTargetContainsHost(c.target, c.host); got != c.want {
			t.Errorf("mtTargetContainsHost(%q,%q)=%v want %v", c.target, c.host, got, c.want)
		}
	}
}

// 资产归属:根域含子域、URL 取主机名、IP/CIDR 精确或网段包含;清单外资产返回空。
func TestMultiTargetAssetAttribution(t *testing.T) {
	targets := []string{"example.com", "10.0.0.0/24", "9.9.9.9"}
	cases := []struct {
		asset *db.Asset
		want  string
	}{
		{&db.Asset{Domain: "api.example.com"}, "example.com"},
		{&db.Asset{RootDomain: "example.com"}, "example.com"},
		{&db.Asset{URL: "https://app.example.com/login"}, "example.com"},
		{&db.Asset{IP: "10.0.0.7"}, "10.0.0.0/24"},
		{&db.Asset{IP: "9.9.9.9"}, "9.9.9.9"},
		{&db.Asset{Domain: "other.net"}, ""},
		{&db.Asset{IP: "8.8.8.8"}, ""},
	}
	for _, c := range cases {
		if got := mtAssetTarget(targets, c.asset); got != c.want {
			t.Errorf("mtAssetTarget(%+v)=%q want %q", c.asset, got, c.want)
		}
	}

	resolved, ok := mtResolveAssetTargets(targets, []*db.Asset{
		{Domain: "a.example.com"}, {Domain: "b.example.com"}, {IP: "10.0.0.3"},
	})
	if !ok || len(resolved) != 2 {
		t.Fatalf("同一目标去重/多目标识别失败: resolved=%v ok=%v", resolved, ok)
	}
	if _, ok := mtResolveAssetTargets(targets, []*db.Asset{{Domain: "other.net"}}); ok {
		t.Fatal("清单外资产必须判定为无法归属")
	}
}

func TestMultiTargetInList(t *testing.T) {
	if _, ok := mtTargetInList([]string{"Example.com"}, " example.com. "); !ok {
		t.Fatal("目标清单匹配应归一化大小写/空白/尾点")
	}
	if _, ok := mtTargetInList([]string{"example.com"}, "example.net"); ok {
		t.Fatal("不在清单内的目标必须被拒绝")
	}
}

// 目标独立性契约是代码固定尾：必须覆盖「各自为战 / 禁止跨目标 / 焦点目标 / 目标内深挖」。
func TestMultiTargetIsolationRule(t *testing.T) {
	for _, kw := range []string{
		"彼此独立", "禁止跨目标", "默认没有任何关联", "各自为战",
		"token", "close_target", "焦点目标", "置信度",
	} {
		if !strings.Contains(multiTargetIsolationRule, kw) {
			t.Errorf("multiTargetIsolationRule 缺少关键约束 %q", kw)
		}
	}
	for _, kw := range []string{
		"数据面", "chain_dead", "跨资产组合链", "跨目标", "coverage",
	} {
		if !strings.Contains(multiTargetFocusRule, kw) {
			t.Errorf("multiTargetFocusRule 缺少关键约束 %q", kw)
		}
	}
	if !strings.Contains(goalsMultiTail, "彼此【独立】") || !strings.Contains(goalsMultiTail, "不同企业") {
		t.Error("goalsMultiTail 必须声明多目标彼此独立、可能来自不同企业")
	}
}

// worker 只应看到自己意图所属的目标，不应把其他目标的进度带进上下文。
func TestWorkerOverviewTrimsOtherTargets(t *testing.T) {
	data := map[string]any{
		"multi_target": map[string]any{
			"mode":  "independent",
			"focus": "a.com",
			"targets": []map[string]any{
				{"target": "a.com", "goal_state": "open", "assets": 3},
				{"target": "b.com", "goal_state": "open", "assets": 9},
			},
		},
	}
	out := renderWorkerGraphOverview(data, "a.com")
	if strings.Contains(out, "b.com") {
		t.Fatalf("worker 视图泄漏了其他目标:\n%s", out)
	}
	if !strings.Contains(out, "a.com") {
		t.Fatalf("worker 视图必须保留本意图所属目标:\n%s", out)
	}

	other := map[string]any{
		"multi_target": map[string]any{"mode": "independent", "targets": []map[string]any{{"target": "a.com"}}},
	}
	if out := renderWorkerGraphOverview(other, ""); strings.Contains(out, "multi_target") {
		t.Fatalf("无目标归属的 worker 不应看到 multi_target 块:\n%s", out)
	}
}
