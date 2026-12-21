package agent

// 内置 HTTP 动作执行器(http_request,2026-11)。
//
// 目的:让 worker 用一个**浏览器指纹一致**的客户端发请求,替代 curl/httpx 和临时
// 手写的 python requests 脚本。实现直接复用 httpAgent 的请求管线(以库的形式内嵌:
// code/third_party/httpagent),因此拿到的是 uTLS 的 Chrome/Firefox TLS 指纹 +
// 与之对齐的 Sec-CH-UA/Sec-Fetch-* 头——这正是反 AI 蜜罐用来判定"自动化工具"的
// 两个维度(uapool.go 里那条"UA/TLS 失配"红线的正面解法)。
//
// 默认**直连**:本项目不启用流量录制,走代理会让目标看到的 TLS 指纹变成代理的,
// 白白丢掉 uTLS 的意义(见 resolveProxy 的 "direct" 分支)。需要走代理时显式传 proxy。
//
// 与 curl 的关系:它不是"禁止 curl",而是首选。prefer 机制会把"优先用它、失败再
// 退回 curl/脚本"的指令追加到 Bash 描述里(server/assembly.go 的 preferredToolNote)。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	einotool "github.com/cloudwego/eino/components/tool"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jaykwok/artex/cover"
	haexec "httpagent/pkg/exec"
	hamodel "httpagent/pkg/model"
	"localtools/pkg/filequery"
)

// httpInlineBodyLimit 是返回给模型的响应体内联上限(字符)。超出则落盘 + 截断预览,
// 与 maxToolOutputChars 保持一致——模型可以用 Read 分段看完整正文。
const httpInlineBodyLimit = maxToolOutputChars

// jsonBody 同时接受字符串与 JSON 对象/数组。
//
// 原 schema 声明 json 为 string,模型传 {"a":1} 时会在**进入 handler 之前**被 harness
// 以 "invalid tool input: json: expected string" 拒掉(task 5 实测 5 次)。让参数容忍
// 两种形态,比要求模型记住"必须序列化成字符串"可靠。
type jsonBody string

func (j *jsonBody) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*j = jsonBody(s)
		return nil
	}
	*j = jsonBody(string(b)) // 对象/数组原样保留为 JSON 文本
	return nil
}

type httpRequestArgs struct {
	URL             string            `json:"url"`
	URLs            []string          `json:"urls"`
	Paths           []string          `json:"paths"`
	Concurrency     int               `json:"concurrency"`
	MaxRequests     int               `json:"max_requests"`
	Method          string            `json:"method"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	JSON            jsonBody          `json:"json"`
	Form            map[string]string `json:"form"`
	Raw             string            `json:"raw"`
	TimeoutMS       int               `json:"timeout_ms"`
	FollowRedirects *bool             `json:"follow_redirects"`
	Insecure        *bool             `json:"insecure"`
	HTTP1           bool              `json:"http1"`
	NoUTLS          bool              `json:"no_utls"`
	BypassTUN       bool              `json:"bypass_tun"`
	Interface       string            `json:"interface"`
	Browser         string            `json:"browser"`
	Resolve         []string          `json:"resolve"`
	Proxy           string            `json:"proxy"`
	AuthBearer      string            `json:"auth_bearer"`
	AuthBasic       string            `json:"auth_basic"`
	MaxBodyBytes    int64             `json:"max_body_bytes"`
	SaveBody        bool              `json:"save_body"`
	InlinePreview   int               `json:"inline_preview_bytes"`
	BodyRegex       string            `json:"body_regex"`
	BodyContext     int               `json:"body_context"`
	BodyLimit       int               `json:"body_limit"`
}

// SetHTTPUserAgent wires the task-stable UA resolver (same value the worker exports as
// $ARTEX_UA). Keeps http_request consistent with curl inside one task — mixing two UAs
// in one engagement is itself a fingerprint.
func (t *ToolSet) SetHTTPUserAgent(fn func(taskID int64) string) { t.httpUA = fn }

// SetHTTPWorkDir wires the spill directory for oversized response bodies.
func (t *ToolSet) SetHTTPWorkDir(dir string) { t.httpWorkDir = dir }

func (t *ToolSet) httpRequest() einotool.BaseTool {
	return writeTool("http_request",
		"发起 HTTP 请求(内置浏览器指纹客户端,优先替代 curl/httpx 与手写 python requests)。默认 uTLS Chrome 指纹 + 对齐的 Sec-CH-UA/Sec-Fetch-* 头,直连目标(不经录制代理)。\n"+
			"三种用法:①单个 url;②urls=[...] 批量请求;③paths=[\"/admin\",\"/api\"] 以 url 为基址做目录枚举(类 dirb)。批量默认并发 8、不跟随重定向(3xx 与 Location 本身就是枚举信号)。\n"+
			"返回单请求:{status, headers, body, body_bytes, saved_to?, timing_ms, tls, metrics}。metrics 用 curl -w 字段:http_code / size_download / time_total / time_connect / time_starttransfer / content_type——**要状态码与大小不必再跑 curl**。\n"+
			"批量返回:{rows:[{url,status,size,time_ms,type,server,location}], hits(非 404), stats}。\n"+
			"4xx/5xx 是正常结果(照常返回),不是工具失败。只有连接/DNS/TLS 层失败才返回错误——那时才退回 curl 或最小脚本,并在 evidence 里写明原因。\n"+
			"传输层 EOF/连接重置会自动重试;uTLS 握手失败会自动降级为标准 TLS 重试,并在结果里标注 tls_fallback。",
		obj(map[string]any{
			"url":                  str("完整 URL(含 http:// 或 https://)。raw 模式下可省略"),
			"method":               str("HTTP 方法,默认 GET"),
			"headers":              map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "请求头(键值对)。不要手写 User-Agent / Sec-CH-UA,客户端会按浏览器指纹自动设置"},
			"body":                 str("原始请求体(与 json/form 互斥)"),
			"json":                 map[string]any{"type": []any{"string", "object", "array"}, "description": "JSON 请求体(可直接给对象/数组,也可给已序列化的字符串);自动设置 Content-Type: application/json"},
			"form":                 map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "表单字段(application/x-www-form-urlencoded)"},
			"raw":                  str("原始 HTTP 报文(Burp/代理日志直接粘贴)。给出时忽略 url/method/headers/body"),
			"timeout_ms":           intp("总超时毫秒,默认 30000"),
			"follow_redirects":     map[string]any{"type": "boolean", "description": "是否跟随重定向,默认 true"},
			"insecure":             map[string]any{"type": "boolean", "description": "跳过 TLS 证书校验。对自签名/内部证书目标设为 true"},
			"http1":                map[string]any{"type": "boolean", "description": "强制 HTTP/1.1。注意:开启后会关闭 uTLS 指纹(浏览器预置的 ALPN 不能安全改写)"},
			"no_utls":              map[string]any{"type": "boolean", "description": "显式禁用 uTLS，改用标准 Go TLS（与 http1 无关；用于目标/本地 TUN 对 uTLS 不友好时）"},
			"bypass_tun":           map[string]any{"type": "boolean", "description": "直连时把 socket 绑到物理网卡，绕过本地 Clash/Mihomo TUN（仅直连生效；代理模式下忽略）"},
			"interface":            str("物理网卡名（配合 bypass_tun；留空/auto 自动选择，如 WLAN/Ethernet）"),
			"browser":              str("uTLS 指纹档案: chrome/firefox/safari/edge,默认 chrome"),
			"resolve":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "DNS 覆盖,形如 host:port:ip(虚拟主机测试用)"},
			"proxy":                str("可选代理(http:// 或 socks5://)。默认直连;走 MITM 代理会覆盖掉 uTLS 指纹"),
			"auth_bearer":          str("Bearer token"),
			"auth_basic":           str("Basic 认证,形如 user:pass"),
			"max_body_bytes":       intp("响应体读取上限,默认 1MiB"),
			"save_body":            map[string]any{"type": "boolean", "description": "为 true 时把完整响应体写入本次意图工作目录,并在结果里返回 saved_to；默认不回灌正文（除非 inline_preview_bytes>0）"},
			"inline_preview_bytes": intp("save_body 或大响应时内联预览的字节数；默认 save_body=true 时为 0（只回元信息），普通大响应默认 4096，最大 30000"),
			"body_regex":           str("只判定内容、不吐正文：对响应体运行正则，返回命中片段与计数，不返回整页正文（适合大响应/单行压缩 HTML）"),
			"body_context":         intp("body_regex 命中点前后各取多少字符，默认 120，上限 1000"),
			"body_limit":           intp("body_regex 最多返回多少条命中，默认 20，上限 100"),
			"urls":                 map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "批量模式:多个完整 URL。与 url 二选一"},
			"paths":                map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "目录枚举模式:以 url 为基址逐个拼接路径(如 [\"/admin\",\"/api\"])"},
			"concurrency":          intp("批量模式并发数,默认 8,上限 32"),
			"max_requests":         intp("批量模式请求总数上限,默认 200,上限 1000"),
		}),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a httpRequestArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("http_request 参数解析失败: " + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" && strings.TrimSpace(a.Raw) == "" && len(a.URLs) == 0 {
				return toolErrorf("http_request 需要 url、urls,或给出 raw 原始报文"), nil
			}
			// 批量模式:urls 直接逐条请求;paths 以 url 为基址做目录枚举(类 dirb)。
			if len(a.URLs) > 0 || len(a.Paths) > 0 {
				return t.httpBatch(ctx, a)
			}
			opts := hamodel.DefaultOptions()
			opts.URL = strings.TrimSpace(a.URL)
			if m := strings.ToUpper(strings.TrimSpace(a.Method)); m != "" {
				opts.Method = m
			}
			// 默认直连；任务有隧道/MITM 时由 httpProxyOrDefault 切到任务出口。
			opts.Proxy = t.httpProxyOrDefault(a.Proxy)
			opts.Insecure = a.Insecure == nil || *a.Insecure
			opts.ForceHTTP1 = a.HTTP1
			opts.NoUTLS = a.NoUTLS
			opts.BypassTUN = a.BypassTUN
			opts.Interface = strings.TrimSpace(a.Interface)
			opts.NoAutoCookie = true
			browser := strings.ToLower(strings.TrimSpace(a.Browser))
			if browser == "" {
				browser = "chrome"
			}
			opts.Browser = browser
			// UA 必须与任务内 curl 用的 $ARTEX_UA 一致:同一场活动混用两个 UA 本身就是指纹。
			opts.UserAgent = t.httpUserAgent()
			if opts.Timeout = time.Duration(a.TimeoutMS) * time.Millisecond; a.TimeoutMS <= 0 {
				opts.Timeout = 30 * time.Second
			}
			if a.FollowRedirects != nil && !*a.FollowRedirects {
				opts.Redirect = "none"
			}
			opts.MaxBodySize = a.MaxBodyBytes
			if opts.MaxBodySize <= 0 {
				opts.MaxBodySize = 1 << 20
			}
			// 请求体:raw > json > form > body
			switch {
			case strings.TrimSpace(a.Raw) != "":
				opts.RawRequest = a.Raw
			case a.JSON != "":
				opts.JSONData = string(a.JSON)
			case len(a.Form) > 0:
				keys := make([]string, 0, len(a.Form))
				for k := range a.Form {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					opts.FormData = append(opts.FormData, k+"="+a.Form[k])
				}
			case a.Body != "":
				opts.Data = a.Body
			}
			if len(a.Headers) > 0 {
				keys := make([]string, 0, len(a.Headers))
				for k := range a.Headers {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					opts.Headers = append(opts.Headers, k+": "+a.Headers[k])
				}
			}
			opts.AuthBearer = strings.TrimSpace(a.AuthBearer)
			opts.AuthBasic = strings.TrimSpace(a.AuthBasic)
			opts.Resolve = a.Resolve

			started := time.Now()
			summary, tlsFallback, err := doHTTP(ctx, opts)
			if err != nil {
				// 连接/DNS/TLS 层失败:给出稳定的结构化错误码,并明确告诉模型可以
				// 退回通用方式且要求留痕。
				return toolErrorf(classifyHTTPFailure(err, time.Since(started)).String(err)), nil
			}

			suppressBody := strings.TrimSpace(a.BodyRegex) != ""
			bodyText, savedTo, truncated, berr := t.renderHTTPBody(ctx, summary.Body, a.SaveBody, a.InlinePreview, suppressBody)
			if berr != nil {
				return toolErrorf(berr.Error()), nil
			}
			out := map[string]any{
				"status":            summary.StatusCode,
				"status_line":       summary.Status,
				"proto":             summary.Proto,
				"headers":           summary.Headers,
				"body":              bodyText,
				"body_bytes":        len(summary.Body),
				"body_inline_bytes": len(bodyText),
				"body_truncated":    truncated,
				"page_class":        classifyHTTPPage(summary.StatusCode, summary.Headers, summary.Body),
				"timing_ms": map[string]any{
					"dns": summary.Timing.DNSLookup.Milliseconds(), "tcp": summary.Timing.TCPConnection.Milliseconds(),
					"tls": summary.Timing.TLSHandshake.Milliseconds(), "ttfb": summary.Timing.TimeToFirstByte.Milliseconds(),
					"total": summary.Timing.Total.Milliseconds(),
				},
			}
			if savedTo != "" {
				out["saved_to"] = savedTo
			}
			if suppressBody {
				contextChars := a.BodyContext
				if contextChars <= 0 {
					contextChars = 120
				}
				if contextChars > 1000 {
					contextChars = 1000
				}
				limit := a.BodyLimit
				if limit <= 0 {
					limit = 20
				}
				if limit > 100 {
					limit = 100
				}
				r := filequery.Window(string(summary.Body), a.BodyRegex, false, contextChars, contextChars, limit)
				out["body"] = ""
				out["body_suppressed"] = true
				out["body_matches"] = r.Matches
				out["match_count"] = r.Total
				out["body_matches_truncated"] = r.Truncated
				out["note"] = "body_regex 模式只回命中片段与计数，不内联整页正文；完整正文可用 saved_to 配合 file_query 读取。"
			}
			// metrics 用 curl -w 的字段名,模型不必再为拿状态码/大小/耗时单独跑一条 curl
			// (task 4 里有 87 次 curl 是为了 -w 指标再存文件)。
			if tlsFallback {
				// 明确标注:本次是标准 TLS 的请求,指纹特征与浏览器不同。
				out["tls_fallback"] = true
			}
			out["metrics"] = map[string]any{
				"http_code":          summary.StatusCode,
				"size_download":      len(summary.Body),
				"time_total":         summary.Timing.Total.Seconds(),
				"time_connect":       summary.Timing.TCPConnection.Seconds(),
				"time_appconnect":    summary.Timing.TLSHandshake.Seconds(),
				"time_starttransfer": summary.Timing.TimeToFirstByte.Seconds(),
				"content_type":       summary.Headers.Get("Content-Type"),
				"url_effective":      opts.URL,
			}
			if summary.TLSInfo != nil {
				out["tls"] = map[string]any{
					"version": summary.TLSInfo.Version, "cipher": summary.TLSInfo.CipherSuite, "sni": summary.TLSInfo.ServerName,
				}
			}
			b, _ := json.Marshal(out)
			return string(b), nil
		})
}

// renderHTTPBody 决定响应体怎么交给模型:
//   - save_body=true：完整落盘，默认只回元信息（inline_preview_bytes=0）；
//   - 大响应但未要求保存：落盘 + 默认 4KB 预览（不再回 30KB 整段）；
//   - 小响应：内联完整正文；
//   - body_regex 非空：只回命中片段/计数，不内联整页。
func (t *ToolSet) renderHTTPBody(ctx context.Context, body []byte, save bool, previewBytes int, suppress bool) (text, savedTo string, truncated bool, err error) {
	if !save && !suppress && len(body) <= httpInlineBodyLimit {
		return string(body), "", false, nil
	}
	dir := t.httpWorkDir
	if dir == "" {
		dir = workRootFrom(ctx)
	}
	if dir == "" {
		if save {
			return "", "", true, fmt.Errorf("save_body=true 但没有可写的工作目录")
		}
		return truncateUTF8Preview(body, previewBytes), "", true, nil
	}
	name := fmt.Sprintf("resp-%d.bin", time.Now().UnixNano())
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		if save {
			return "", "", true, fmt.Errorf("保存响应体失败: %w", err)
		}
		return truncateUTF8Preview(body, previewBytes), "", true, nil
	}
	if previewBytes <= 0 {
		if !save {
			previewBytes = 4096
		}
	}
	if previewBytes > httpInlineBodyLimit {
		previewBytes = httpInlineBodyLimit
	}
	if suppress || previewBytes == 0 {
		return "", path, true, nil
	}
	return truncateUTF8Preview(body, previewBytes), path, true, nil
}

// classifyHTTPPage 是轻量页面类型判别（challenge/debug/normal/redirect），
// 用于自动拉取时直接跳过挑战页、识别调试页，不必先内联整页再人工比 size。
func classifyHTTPPage(status int, headers http.Header, body []byte) string {
	if status >= 300 && status < 400 {
		return "redirect"
	}
	low := strings.ToLower(string(body))
	if len(low) > 8192 {
		low = low[:8192]
	}
	for _, kw := range []string{"just a moment", "attention required", "cloudflare", "captcha", "challenge", "cf-chl", "incapsula", "sucuri"} {
		if strings.Contains(low, kw) {
			return "challenge"
		}
	}
	for _, kw := range []string{"app_key", "ignition", "sqlstate", "stack trace", "whoops", "laravel", "debugbar"} {
		if strings.Contains(low, kw) {
			return "debug"
		}
	}
	return "normal"
}

// saveHTTPBody 把批量响应体写入当前意图/会话目录，返回路径。
func (t *ToolSet) saveHTTPBody(ctx context.Context, body []byte) string {
	dir := t.httpWorkDir
	if dir == "" {
		dir = workRootFrom(ctx)
	}
	if dir == "" || len(body) == 0 {
		return ""
	}
	name := fmt.Sprintf("resp-%d.bin", time.Now().UnixNano())
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return ""
	}
	return path
}

// truncateUTF8Preview 取前 n 字节并在 UTF-8 字符边界处回退,避免切出半个汉字。
func truncateUTF8Preview(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	end := n
	for end > 0 && !utf8.ValidString(string(b[:end])) {
		end--
	}
	return string(b[:end]) + "\n…(已截断,完整内容见 saved_to)"
}

// isUTLSError 判断是否为 uTLS 指纹握手失败(而非目标不可达/证书问题)——
// 只有这类才值得换标准 TLS 重试。
func isUTLSError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "utls") || strings.Contains(s, "handshake failed")
}

// httpTransportRetries 是传输层瞬断(EOF/连接重置)的自动重试次数。
//
// 背景:2026-11 实测任务里出现过「同一时刻所有目标(含纯 http)同时 EOF」——前一秒
// 同一工具还能 200。这类失败不是目标指纹拦截,而是本地 TUN/代理(fake-ip 常见
// 198.18.0.0/15)抖动或链路瞬断。单次失败就让模型退回 curl 代价过高,因此对这类
// 可重试错误做小步退避重试;HTTP 状态码错误(4xx/5xx)不重试。
const httpTransportRetries = 2

// httpFailure is the structured form of a transport/TLS failure. The tool
// returns it as a stable, greppable prefix so a model or operator doesn't have
// to parse the whole prose error.
type httpFailure struct {
	Code    string
	Stage   string
	Remote  string
	Elapsed time.Duration
}

var httpAddrRe = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3}):\d+\b`)

func isFakeIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func classifyHTTPFailure(err error, elapsed time.Duration) httpFailure {
	f := httpFailure{Code: "request_failed", Stage: "request", Elapsed: elapsed}
	if err == nil {
		return f
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "connection refused"):
		f.Code, f.Stage = "connect_refused", "tcp"
	case strings.Contains(s, "no such host"):
		f.Code, f.Stage = "dns_nxdomain", "dns"
	case strings.Contains(s, "tls") || strings.Contains(s, "utls") || strings.Contains(s, "handshake"):
		f.Code, f.Stage = "tls_timeout", "tls"
	case strings.Contains(s, "eof") || strings.Contains(s, "connection reset"):
		f.Code, f.Stage = "connection_reset", "transport"
	case strings.Contains(s, "timeout"):
		f.Code, f.Stage = "timeout", "timeout"
	case strings.Contains(s, "canceled") || strings.Contains(s, "cancelled"):
		f.Code, f.Stage = "cancelled", "request"
	}
	if m := httpAddrRe.FindStringSubmatch(err.Error()); len(m) > 1 {
		f.Remote = m[1]
	}
	if ip := net.ParseIP(f.Remote); ip != nil && isFakeIP(ip) {
		f.Code, f.Stage = "tun_fake_ip", "tun_egress"
	}
	return f
}

func (f httpFailure) String(err error) string {
	tun := ""
	if ifaces := TUNInterfaces(); len(ifaces) > 0 {
		tun = " tun_interfaces=" + strings.Join(ifaces, ",")
	}
	return fmt.Sprintf(
		"http_request 失败 [code=%s stage=%s remote_ip=%s elapsed_ms=%d%s]: %v。可退回 curl 或最小脚本;退回时在 evidence 里写明「http_request 失败:%v,改用 curl」。",
		f.Code, f.Stage, f.Remote, f.Elapsed.Milliseconds(), tun, err, err,
	)
}

// doHTTP 执行一次 HTTP 请求,带两类自愈:
//  1. uTLS 握手失败 → 换标准 Go TLS 重试(部分目标会 RST 浏览器指纹的 ClientHello);
//  2. 传输层瞬断(EOF / 连接重置)→ 小步退避重试。
//
// 返回的 tlsFallback=true 表示本次实际走的是标准 TLS(指纹与浏览器不同,调用方要标注)。
func doHTTP(ctx context.Context, opts hamodel.Options) (*hamodel.ResponseSummary, bool, error) {
	var lastErr, stdErr error
	for attempt := 0; attempt <= httpTransportRetries; attempt++ {
		if attempt > 0 {
			delay := time.Duration(300*(1<<(attempt-1))) * time.Millisecond // 300ms, 600ms
			select {
			case <-ctx.Done():
				return nil, false, describeTransportError(lastErr, stdErr)
			case <-time.After(delay):
			}
		}
		summary, err := haexec.Do(ctx, opts)
		if err == nil {
			return summary, false, nil
		}
		lastErr = err
		stdErr = nil
		if isUTLSError(err) {
			retry := opts
			retry.NoUTLS = true
			if s2, e2 := haexec.Do(ctx, retry); e2 == nil {
				return s2, true, nil
			} else {
				stdErr = e2
			}
		}
		if !isRetryableTransportError(err) && !isRetryableTransportError(stdErr) {
			break
		}
	}
	return nil, false, describeTransportError(lastErr, stdErr)
}

// isRetryableTransportError 只认「链路瞬断」类错误;证书、DNS NXDOMAIN、超时
// (可能本身就很贵)与上下文取消都不重试。
func isRetryableTransportError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, k := range []string{"eof", "connection reset", "connection aborted", "forcibly closed", "broken pipe", "temporarily unavailable", "network is unreachable"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// describeTransportError 把「uTLS 失败 + 标准 TLS 也失败」两个原因都带出来,并给出
// 可操作的判断线索。旧实现只回第一个错误,标准 TLS 的真实失败原因被吞掉,排障时容易
// 误判成「uTLS 被目标封了」。
func describeTransportError(primary, stdErr error) error {
	if primary == nil {
		return errors.New("请求失败")
	}
	if stdErr != nil {
		return fmt.Errorf(
			"uTLS 握手失败:%v;改用标准 TLS 重试仍失败:%v。连续 EOF/连接重置常见于本地 TUN/代理抖动或目标主动 RST,建议先用 curl 确认网络可达",
			primary, stdErr)
	}
	if isRetryableTransportError(primary) {
		return fmt.Errorf(
			"%v。连接在传输/TLS 阶段被中途关闭,常见于本地 TUN/代理抖动或目标 RST;已自动重试 %d 次仍失败,建议先用 curl 确认网络可达",
			primary, httpTransportRetries)
	}
	return primary
}

// httpUserAgent 返回任务稳定的 UA(worker 注入 Bash 的 $ARTEX_UA 同源)。
// httpProxyOrDefault picks the egress for http_request-like tools. When the task
// has a tunnel/MITM proxy, it wins over the historical "direct" default (all target
// traffic must go through the tunnel); an explicitly different proxy is honored.
func (t *ToolSet) httpProxyOrDefault(explicit string) string {
	explicit = strings.TrimSpace(explicit)
	if explicit != "" && !strings.EqualFold(explicit, "direct") {
		return explicit
	}
	if t.httpProxy != "" {
		return t.httpProxy
	}
	return "direct"
}

func (t *ToolSet) httpUserAgent() string {
	if t.httpUA != nil {
		return t.httpUA(t.taskID)
	}
	return cover.UA
}

// httpBatch 处理 urls / paths 两种批量模式。
//
// paths 模式等价于目录枚举(dirb):以 url 为基址逐条拼接。批量默认**不跟随重定向**
// ——枚举时 3xx 本身就是信号(Location 会回填),跟随反而把差异抹平。
func (t *ToolSet) httpBatch(ctx context.Context, a httpRequestArgs) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(a.URL), "/")
	var targets []string
	for _, u := range a.URLs {
		if s := strings.TrimSpace(u); s != "" {
			targets = append(targets, s)
		}
	}
	if len(a.Paths) > 0 {
		if base == "" {
			return toolErrorf("paths 模式需要 url 作为基址"), nil
		}
		for _, p := range a.Paths {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			targets = append(targets, base+p)
		}
	}
	capN := a.MaxRequests
	if capN <= 0 {
		capN = 200
	}
	if capN > 1000 {
		capN = 1000
	}
	truncated := false
	if len(targets) > capN {
		targets = targets[:capN]
		truncated = true
	}
	conc := a.Concurrency
	if conc <= 0 {
		conc = 8
	}
	if conc > 32 {
		conc = 32
	}
	method := strings.ToUpper(strings.TrimSpace(a.Method))
	if method == "" {
		method = "GET"
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if a.TimeoutMS <= 0 {
		timeout = 15 * time.Second
	}
	browser := strings.ToLower(strings.TrimSpace(a.Browser))
	if browser == "" {
		browser = "chrome"
	}
	follow := a.FollowRedirects != nil && *a.FollowRedirects

	rows := make([]map[string]any, len(targets))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, u := range targets {
		wg.Add(1)
		go func(i int, u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			opts := hamodel.DefaultOptions()
			opts.URL, opts.Method = u, method
			opts.Proxy = t.httpProxyOrDefault(a.Proxy)
			opts.Insecure = a.Insecure == nil || *a.Insecure
			opts.ForceHTTP1 = a.HTTP1
			opts.NoUTLS = a.NoUTLS
			opts.BypassTUN = a.BypassTUN
			opts.Interface = strings.TrimSpace(a.Interface)
			opts.NoAutoCookie = true
			opts.Browser = browser
			opts.UserAgent = t.httpUserAgent()
			opts.Timeout = timeout
			if a.SaveBody {
				opts.MaxBodySize = a.MaxBodyBytes
				if opts.MaxBodySize <= 0 {
					opts.MaxBodySize = 8 << 20 // 批量落盘默认最多读 8MiB/URL
				}
			} else {
				opts.MaxBodySize = 64 << 10 // 批量枚举只要状态与大小
			}
			if !follow {
				opts.Redirect = "none"
			}
			switch {
			case a.JSON != "":
				opts.JSONData = string(a.JSON)
			case len(a.Form) > 0:
				for k, v := range a.Form {
					opts.FormData = append(opts.FormData, k+"="+v)
				}
			case a.Body != "":
				opts.Data = a.Body
			}
			for k, v := range a.Headers {
				opts.Headers = append(opts.Headers, k+": "+v)
			}
			opts.AuthBearer, opts.AuthBasic = strings.TrimSpace(a.AuthBearer), strings.TrimSpace(a.AuthBasic)

			started := time.Now()
			summary, _, err := doHTTP(ctx, opts)
			row := map[string]any{"url": u}
			if err != nil {
				f := classifyHTTPFailure(err, time.Since(started))
				row["error"] = err.Error()
				row["error_code"] = f.Code
				row["stage"] = f.Stage
				row["remote_ip"] = f.Remote
				row["elapsed_ms"] = f.Elapsed.Milliseconds()
			} else {
				row["status"] = summary.StatusCode
				row["size"] = len(summary.Body)
				row["time_ms"] = summary.Timing.Total.Milliseconds()
				row["page_class"] = classifyHTTPPage(summary.StatusCode, summary.Headers, summary.Body)
				row["body_bytes"] = len(summary.Body)
				if a.SaveBody {
					if p := t.saveHTTPBody(ctx, summary.Body); p != "" {
						row["saved_path"] = p
					}
				}
				if ct := summary.Headers.Get("Content-Type"); ct != "" {
					row["type"] = ct
				}
				if srv := summary.Headers.Get("Server"); srv != "" {
					row["server"] = srv
				}
				if loc := summary.Headers.Get("Location"); loc != "" {
					row["location"] = loc
				}
			}
			rows[i] = row
		}(i, u)
	}
	wg.Wait()

	stats := map[string]int{"ok_2xx": 0, "redirect_3xx": 0, "client_4xx": 0, "server_5xx": 0, "errors": 0}
	var hits []map[string]any
	for _, r := range rows {
		if _, bad := r["error"]; bad {
			stats["errors"]++
			continue
		}
		st, _ := r["status"].(int)
		switch {
		case st >= 200 && st < 300:
			stats["ok_2xx"]++
		case st >= 300 && st < 400:
			stats["redirect_3xx"]++
		case st >= 400 && st < 500:
			stats["client_4xx"]++
		case st >= 500:
			stats["server_5xx"]++
		}
		// 枚举时 404 是噪声;非 404 才值得看。
		if st != 404 {
			hits = append(hits, r)
		}
	}
	out := map[string]any{
		"mode": "batch", "requested": len(targets), "returned": len(rows),
		"truncated": truncated, "concurrency": conc, "follow_redirects": follow,
		"stats": stats, "rows": rows, "hits": hits,
	}
	if len(hits) == 0 {
		out["note"] = "全部为 404 或全部失败;若目标在本机有 TUN/代理,确认直连可达后再判断。"
	}
	b, _ := json.Marshal(out)
	return string(b), nil
}
