// Package jsextract is the engine behind the js_extract tool: pull endpoints,
// secrets, routes, wallet-related code, sourcemaps and env var names out of a
// JS/HTML/text blob in one pass, deduplicated and capped.
//
// 为什么单独成库:同一份 JS 常被反复"读全文 + 换正则"地分析(task 4 里同一个
// chunk_main.js 被完整读了 22 次)。把提取规则收在一处,既不依赖模型每次写对正则,
// 也便于单测覆盖。
package jsextract

import (
	"regexp"
	"sort"
	"strings"
)

// Presets lists every supported extraction category.
var Presets = []string{"endpoints", "secrets", "routes", "wallets", "sourcemaps", "env"}

var (
	// 字符类刻意**不含**单引号:它虽属 RFC3986 允许字符,但在 JS 源码里几乎总是
	// 字符串字面量的收尾,吞进去会把后续代码一起带进结果(task 5 实测:
	// "…node-env',G=" )。匹配后再裁掉尾部标点做二次保险。
	reURL    = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{4,}`)
	rePath   = regexp.MustCompile(`["'` + "`" + `](/[A-Za-z0-9_\-/.%]{2,})["'` + "`" + `]`)
	reSecret = regexp.MustCompile(`(?i)(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|password\s*[:=]\s*["'][^"']{3,}["']|bearer\s+[A-Za-z0-9._-]{16,})`)
	reRoute  = regexp.MustCompile(`path\s*:\s*["']([^"']+)["']`)
	reSource = regexp.MustCompile(`sourceMappingURL=([^\s*]+)`)
	reEnv    = regexp.MustCompile(`process\.env\.([A-Z0-9_]{2,})`)
	reWallet = regexp.MustCompile(`(?i)(mnemonic|privatekey|generatemnemonic|助记词|私钥|导入钱包|创建钱包|导出私钥|钱包地址)`)
)

// noiseHosts 是「框架/标准组织」的域,永远不是目标资产。不过滤会让 nextjs.org 的
// 内置错误提示链接占满结果(task 5 实测 18 条里占 9 条)。
// 只过滤**域**、不过滤路径前缀:有些目标确实把数据放在 /_next/data/ 之类路径下。
var noiseHosts = []string{
	"nextjs.org", "react.dev", "reactjs.org", "w3.org", "schema.org",
	"json-schema.org", "npmjs.com", "github.com/facebook", "unpkg.com",
}

func isNoiseURL(u string) bool {
	low := strings.ToLower(u)
	for _, h := range noiseHosts {
		if strings.Contains(low, "//"+h+"/") || strings.HasSuffix(low, "//"+h) {
			return true
		}
	}
	return false
}

// trimURLTail 裁掉尾部标点(引号/逗号/句号/右括号等),这些极少是 URL 的一部分。
func trimURLTail(u string) string {
	return strings.TrimRight(u, `.,;:!?)]}'"`)
}

// Result is one preset's output.
type Result struct {
	Count int      `json:"count"`
	Items []string `json:"items"`
}

// Extract runs the requested presets over text. Unknown presets degrade to a
// literal "lines containing this word" search, so a typo still yields something
// useful instead of an error.
func Extract(text string, presets []string, limit int) map[string]Result {
	if len(presets) == 0 {
		presets = []string{"endpoints", "secrets"}
	}
	if limit <= 0 {
		limit = 60
	}
	if limit > 200 {
		limit = 200
	}
	out := make(map[string]Result, len(presets))
	for _, p := range presets {
		out[strings.ToLower(strings.TrimSpace(p))] = extractOne(text, strings.ToLower(strings.TrimSpace(p)), limit)
	}
	return out
}

func extractOne(text, preset string, limit int) Result {
	seen := map[string]bool{}
	items := []string{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || len(s) > 500 || seen[s] || len(items) >= limit {
			return
		}
		seen[s] = true
		items = append(items, s)
	}
	switch preset {
	case "endpoints":
		for _, m := range reURL.FindAllString(text, -1) {
			m = trimURLTail(m)
			if isNoiseURL(m) {
				continue
			}
			add(m)
		}
		for _, m := range rePath.FindAllStringSubmatch(text, -1) {
			add(m[1])
		}
	case "secrets":
		for _, m := range reSecret.FindAllString(text, -1) {
			add(m)
		}
	case "routes":
		for _, m := range reRoute.FindAllStringSubmatch(text, -1) {
			add(m[1])
		}
	case "sourcemaps":
		for _, m := range reSource.FindAllStringSubmatch(text, -1) {
			add(m[1])
		}
	case "env":
		names := []string{}
		for _, m := range reEnv.FindAllStringSubmatch(text, -1) {
			names = append(names, m[1])
		}
		sort.Strings(names)
		for _, n := range names {
			add(n)
		}
	case "wallets":
		// 整行返回:关键词本身没有判断价值,周围的调用/赋值才有。
		for _, line := range lines(text) {
			if reWallet.MatchString(line) {
				add(clip(strings.TrimSpace(line), 240))
			}
		}
	default:
		if preset != "" {
			for _, line := range lines(text) {
				if strings.Contains(strings.ToLower(line), preset) {
					add(clip(strings.TrimSpace(line), 240))
				}
			}
		}
	}
	return Result{Count: len(items), Items: items}
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
