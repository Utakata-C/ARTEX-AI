package jsextract

import "testing"

func TestExtractPresetsAndDedup(t *testing.T) {
	js := `
fetch("https://api.example.com/v1");
fetch("https://api.example.com/v1");
var jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij";
const r = { path: "/dashboard" };
//# sourceMappingURL=app.js.map
const k = process.env.API_SECRET;
generateMnemonic(); // 助记词
`
	res := Extract(js, []string{"endpoints", "secrets", "routes", "sourcemaps", "env", "wallets"}, 60)
	// endpoints 同时包含 URL 与引号内的绝对路径;/dashboard 也会被 routes 之外的
	// 路径规则命中,所以这里断言的是「同一项不重复」。
	seen := map[string]bool{}
	for _, it := range res["endpoints"].Items {
		if seen[it] {
			t.Fatalf("endpoints 未去重: %+v", res["endpoints"].Items)
		}
		seen[it] = true
	}
	if !seen["https://api.example.com/v1"] {
		t.Fatalf("endpoints 缺少 URL: %+v", res["endpoints"].Items)
	}
	if res["secrets"].Count != 1 {
		t.Fatalf("secrets 提取失败: %+v", res["secrets"])
	}
	if res["routes"].Count != 1 || res["routes"].Items[0] != "/dashboard" {
		t.Fatalf("routes 提取失败: %+v", res["routes"])
	}
	if res["sourcemaps"].Count != 1 {
		t.Fatalf("sourcemaps 提取失败: %+v", res["sourcemaps"])
	}
	if res["env"].Count != 1 || res["env"].Items[0] != "API_SECRET" {
		t.Fatalf("env 提取失败: %+v", res["env"])
	}
	if res["wallets"].Count != 1 {
		t.Fatalf("wallets 提取失败: %+v", res["wallets"])
	}
}

func TestExtractLimit(t *testing.T) {
	js := "/a /b /c /d"
	// 路径需要被引号包裹才算接口
	js = `"/a" "/b" "/c" "/d"`
	res := Extract(js, []string{"endpoints"}, 2)
	if res["endpoints"].Count > 2 {
		t.Fatalf("limit 未生效: %+v", res["endpoints"])
	}
}
