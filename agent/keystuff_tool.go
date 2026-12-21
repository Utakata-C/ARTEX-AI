package agent

// key_extract 的工具外壳(2026-12)。引擎在 third_party/localtools/pkg/keystuff。
//
// 起因:目标 3(拿私钥/助记词/热钱包)的核心物——PEM 私钥块、BIP39 助记词——之前在
// 每次任务里靠模型现写正则 + js_extract 的 wallets 预设(那个只找"含关键词的行",
// 不提取内容)。本工具把「私钥块 + 助记词内容」的提取收在一处,支持:
//   - 主动收集:传 url 抓取目标资源,或 path 扫任务工作目录内的文件;
//   - 被动收集:传 text(已有工具输出/响应体/脚本产物)直接提取。
//
// 与 js_extract 的关系:js_extract 面向 JS 里的接口/密钥/路由,key_extract 专注
// 私钥与助记词这两类"高价值原语"的内容提取,规则更针对(完整 PEM 块 + 词序列校验)。

import (
	"context"
	"encoding/json"
	einotool "github.com/cloudwego/eino/components/tool"
	"strings"

	haexec "httpagent/pkg/exec"
	hamodel "httpagent/pkg/model"
	"localtools/pkg/filequery"
	"localtools/pkg/keystuff"
)

type keyExtractArgs struct {
	Text     string `json:"text"`
	Path     string `json:"path"`
	URL      string `json:"url"`
	MaxItems int    `json:"max_items"`
}

func (t *ToolSet) keyExtract() einotool.BaseTool {
	return readTool("key_extract",
		"【私钥/助记词提取】从目标资源里提取**私钥块与 BIP39 助记词内容**（而非只找含关键词的行），替代每次手写正则。三种输入任选其一：\n"+
			"① text=直接把已拿到的文本/响应体/脚本输出贴进来（**被动收集**，不额外请求）；\n"+
			"② url=抓取目标 URL 后提取（**主动收集**，走任务出口）；\n"+
			"③ path=扫描任务工作目录内的文件（**主动收集**，本地文件）。\n"+
			"返回两类：\n"+
			"  · private_key=完整 PEM/OpenSSH/PGP 私钥块（含 ENCRYPTED PRIVATE KEY）；\n"+
			"  · mnemonic=12/15/18/21/24 词的助记词候选（结构+词形+上下文三重过滤，命中助记词上下文或整行词序列才采纳）。\n"+
			"每类去重排序，默认最多 50 条。命中高价值原语（私钥/助记词）后应立即用 add_credential 登记（source_type=leaked），不要只留 fact。",
		obj(map[string]any{
			"text":      map[string]any{"type": "string", "description": "（被动收集）要提取的文本内容，如刚抓到的响应体/配置文件/脚本输出"},
			"url":       map[string]any{"type": "string", "description": "（主动收集）抓取该 URL 后提取（与 text/path 三选一）"},
			"path":      map[string]any{"type": "string", "description": "（主动收集）任务工作目录内的文件路径，扫描其内容"},
			"max_items": map[string]any{"type": "integer", "description": "每类返回上限，默认 50，上限 200"},
		}),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a keyExtractArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("key_extract 参数解析失败: " + err.Error()), nil
			}
			var (
				data   []byte
				source string
			)
			switch {
			case strings.TrimSpace(a.Text) != "":
				data, source = []byte(a.Text), "text"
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
					return toolErrorf("key_extract 抓取失败: " + err.Error()), nil
				}
				data, source = summary.Body, u
			default:
				return toolErrorf("key_extract 需要 text / url / path 之一"), nil
			}
			limit := a.MaxItems
			if limit <= 0 {
				limit = 50
			}
			if limit > 200 {
				limit = 200
			}
			items := keystuff.ExtractKeys(string(data), limit)
			out := map[string]any{"source": source, "bytes": len(data), "count": len(items)}
			// 结构化返回(带 kind 与 value),worker 直接用 add_credential 登记。
			flat := make([]map[string]any, 0, len(items))
			for _, it := range items {
				row := map[string]any{"kind": string(it.Kind), "value": it.Value}
				if it.Line != "" {
					row["context"] = it.Line
				}
				flat = append(flat, row)
			}
			out["items"] = flat
			out["summary"] = keystuff.Summary(items)
			b, _ := json.Marshal(out)
			return toolText(string(b)), nil
		})
}
