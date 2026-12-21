package agent

// js_extract 的工具外壳(2026-11)。引擎在 code/third_party/localtools/pkg/jsextract。
//
// 起因(task 4 实测):同一个 chunk_main.js / CLR4sgC3.js 被完整读了 22+ 次,每次换一个
// 正则找「接口、助记词、私钥、sourcemap」。这类工作有固定套路,应该由工具一次做完并
// 只返回去重后的结果,而不是让模型反复把整段 JS 放进上下文。

import (
	"context"
	"encoding/json"
	einotool "github.com/cloudwego/eino/components/tool"
	"strings"

	haexec "httpagent/pkg/exec"
	hamodel "httpagent/pkg/model"
	"localtools/pkg/filequery"
	"localtools/pkg/jsextract"
)

type jsExtractArgs struct {
	Path     string   `json:"path"`
	URL      string   `json:"url"`
	Presets  []string `json:"presets"`
	MaxItems int      `json:"max_items"`
}

func (t *ToolSet) jsExtract() einotool.BaseTool {
	return readTool("js_extract",
		"从一个 JS/HTML/文本文件(或 URL)里**一次性**提取兴趣点,替代「反复 Get-Content + 换正则」:\n"+
			"- endpoints:URL 与绝对路径接口\n- secrets:JWT/AWS key/sk-*/私钥头/password 赋值/bearer\n"+
			"- routes:路由表 path 字段\n- wallets:助记词/私钥/钱包相关代码行\n- sourcemaps:sourceMappingURL\n- env:process.env 变量名\n"+
			"返回去重后的列表与计数(默认每类最多 60 条)。文件必须在任务工作目录内;也可传 url 直接抓取(uTLS 指纹)。",
		obj(map[string]any{
			"path":      str("本地文件路径(任务工作目录内)"),
			"url":       str("或者直接抓取一个 URL(与 path 二选一)"),
			"presets":   map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": jsextract.Presets}, "description": "要提取的类别,默认 endpoints+secrets"},
			"max_items": intp("每个预设返回上限,默认 60,上限 200"),
		}),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a jsExtractArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("js_extract 参数解析失败: " + err.Error()), nil
			}
			var (
				data   []byte
				source string
			)
			switch {
			case strings.TrimSpace(a.Path) != "":
				full, err := t.resolveTaskFile(ctx, a.Path)
				if err != nil {
					return toolErrorf(err.Error()), nil
				}
				raw, _, err := filequery.Read(full)
				if err != nil {
					return toolErrorf(err.Error()), nil
				}
				data, source = raw, full
			case strings.TrimSpace(a.URL) != "":
				u := strings.TrimSpace(a.URL)
				opts := hamodel.DefaultOptions()
				opts.URL = u
				opts.Proxy = t.httpProxyOrDefault("")
				opts.Insecure = true
				opts.Browser = "chrome"
				opts.UserAgent = t.httpUserAgent()
				opts.MaxBodySize = 8 << 20
				summary, err := haexec.Do(ctx, opts)
				if err != nil {
					return toolErrorf("js_extract 抓取失败: " + err.Error()), nil
				}
				data, source = summary.Body, u
			default:
				return toolErrorf("js_extract 需要 path 或 url"), nil
			}
			limit := a.MaxItems
			if limit <= 0 {
				limit = 60
			}
			if limit > 200 {
				limit = 200
			}
			results := jsextract.Extract(string(data), a.Presets, limit)
			out := map[string]any{"source": source, "bytes": len(data)}
			total := 0
			for k, v := range results {
				out[k] = v
				total += v.Count
			}
			out["total"] = total
			b, _ := json.Marshal(out)
			return string(b), nil
		})
}
