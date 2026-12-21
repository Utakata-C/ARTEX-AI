package agent

// file_query 的工具外壳(2026-11)。
//
// 引擎在 code/third_party/localtools/pkg/filequery(纯库,可单测);
// 这里只负责:解析路径并做工作目录隔离、读文件、按模式返回 JSON、缓存内容哈希。
//
// 背景(task 4 实测):688 次 Bash 里约 60% 是 Get-Content/Select-String 整段读文件,
// 平均输出 2028 字符;同一个 chunk_main.js 被完整读了 22 次。工具输出会随每轮重新
// 发送,所以"只回匹配行"省的不只是首次输出。

import (
	"context"
	"encoding/json"
	"fmt"
	einotool "github.com/cloudwego/eino/components/tool"
	"html"
	"log"
	"os"
	"path/filepath"
	"strings"

	"localtools/pkg/filequery"
)

type fileQueryArgs struct {
	Path         string `json:"path"`
	Mode         string `json:"mode"`
	Pattern      string `json:"pattern"`
	IgnoreCase   bool   `json:"ignore_case"`
	Context      int    `json:"context"`
	Offset       int    `json:"offset"`
	Limit        int    `json:"limit"`
	ContextChars int    `json:"context_chars"`
	CharOffset   int    `json:"char_offset"`
	CharLimit    int    `json:"char_limit"`
	DecodeHTML   bool   `json:"decode_html"`
}

func (t *ToolSet) fileQuery() einotool.BaseTool {
	return readTool("file_query",
		"按需读取任务工作目录内的大文件:**不要再 Get-Content 整段打印**。\n"+
			"mode=search:正则/子串检索,只回匹配行(行号、上下文、命中总数);mode=slice:回指定行区间;mode=info:回大小/行数/编码/sha256(重复查同一文件时用它判断是否变化)。\n"+
			"自动解 gzip、自动转 UTF-16;二进制只回类型信息。输出默认上限 8000 字符,超出标注截断与 next_offset。\n"+
			"**可读主机任意路径**（相对当前意图目录，或绝对路径）；越出任务目录的读取写审计日志。",
		obj(map[string]any{
			"path":          str("文件路径:相对当前意图工作目录,或工作目录内的绝对路径"),
			"mode":          str("search(默认)| slice | info | text"),
			"pattern":       str("search 用的正则;非法正则自动按字面子串匹配"),
			"decode_html":   map[string]any{"type": "boolean", "description": "mode=text 时解码 HTML 实体(&amp; &lt; &#x27; 等),输出可读文本"},
			"ignore_case":   map[string]any{"type": "boolean", "description": "search 时忽略大小写"},
			"context":       intp("search 时每条匹配附带的上下行数,默认 0,上限 5"),
			"context_chars": intp("单行/超长行文件(minified JS)用:命中点前后各取 N 个字符,默认 120。这类文件按行返回等于返回整个文件"),
			"char_offset":   intp("mode=slice 且文件为单行时,按字符偏移取窗口(配合 search 返回的 char_offset)"),
			"char_limit":    intp("mode=slice 且文件为单行时取多少字符,默认 2000"),
			"offset":        intp("slice:起始行(0 基);search:跳过前 N 条匹配"),
			"limit":         intp("返回条数上限:search 默认 40(上限 200),slice 默认 200 行"),
		}, "path"),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a fileQueryArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("file_query 参数解析失败: " + err.Error()), nil
			}
			if strings.ContainsAny(a.Path, "*?") {
				return t.fileQueryGlob(ctx, a)
			}
			full, err := t.resolveTaskFile(ctx, a.Path)
			if err != nil {
				return toolErrorf(err.Error()), nil
			}
			data, info, err := filequery.Read(full)
			if err != nil {
				if os.IsNotExist(err) {
					return toolErrorf("file_query 读取失败: " + err.Error() +
						"（若上一步命令被平台拦截，产物可能根本没生成；先确认审批/上一步是否成功，再判断文件不存在）"), nil
				}
				return toolErrorf(err.Error()), nil
			}
			text := string(data)
			hash := filequery.Hash(data)
			mode := strings.ToLower(strings.TrimSpace(a.Mode))
			if mode == "" {
				mode = "search"
			}
			switch mode {
			case "info":
				r := filequery.Info(data)
				out := map[string]any{
					"path": full, "size": info.Size(), "lines": r.Lines,
					"binary": r.Binary, "sha256": r.Hash, "encoding": r.Encoding,
				}
				prev, seen := t.fileHashOf(full)
				out["changed"] = !seen || prev != hash
				t.rememberFileHash(full, hash)
				return jsonText(out), nil

			case "text":
				content := text
				if a.DecodeHTML {
					content = html.UnescapeString(content)
				}
				r := filequery.CharSlice(content, 0, filequery.MaxChars, filequery.MaxChars)
				return jsonText(map[string]any{
					"path": full, "mode": "text", "returned": r.Returned, "total_chars": r.Total,
					"content": r.Content, "truncated": r.Truncated, "decoded_html": a.DecodeHTML,
				}), nil

			case "slice":
				// 单行大文件(minified JS / 单行 JSON):按行切片没有意义,改按字符。
				if a.CharOffset > 0 || a.CharLimit > 0 || filequery.LooksMinified(text) {
					r := filequery.CharSlice(text, a.CharOffset, a.CharLimit, filequery.MaxChars)
					return jsonText(map[string]any{
						"path": full, "mode": "char_slice", "char_offset": r.Offset, "returned": r.Returned,
						"total_chars": r.Total, "content": r.Content, "truncated": r.Truncated, "next_offset": r.NextOffset,
					}), nil
				}
				r := filequery.Slice(text, a.Offset, a.Limit, filequery.MaxChars)
				return jsonText(map[string]any{
					"path": full, "offset": r.Offset, "returned": r.Returned, "lines": r.Lines,
					"content": r.Content, "truncated": r.Truncated, "next_offset": r.NextOffset,
				}), nil

			default: // search
				if strings.TrimSpace(a.Pattern) == "" {
					return toolErrorf("mode=search 需要 pattern;要看整段请用 mode=slice,或先 mode=info"), nil
				}
				limit := a.Limit
				if limit <= 0 {
					limit = 40
				}
				if limit > 200 {
					limit = 200
				}
				cx := a.Context
				if cx < 0 {
					cx = 0
				}
				if cx > 5 {
					cx = 5
				}
				// 单行大文件,或显式要求字符窗口时:返回「前 N + 匹配 + 后 N」字符,
				// 而不是整行——minified JS 里整行就是整个文件。
				if a.ContextChars > 0 || filequery.LooksMinified(text) {
					r := filequery.Window(text, a.Pattern, a.IgnoreCase, a.ContextChars, a.ContextChars, limit)
					return jsonText(map[string]any{
						"path": full, "mode": "window", "pattern": a.Pattern,
						"total_matches": r.Total, "returned": r.Returned, "matches": r.Matches,
						"truncated": r.Truncated, "next_offset": r.NextOffset,
						"note": "文件为单行/超长行,已按字符窗口返回(char_offset + snippet);用 char_offset 配合 mode=slice 可取更大范围",
					}), nil
				}
				r := filequery.Search(text, a.Pattern, a.IgnoreCase, cx, a.Offset, limit)
				return jsonText(map[string]any{
					"path": full, "pattern": a.Pattern, "total_matches": r.Total,
					"returned": r.Returned, "matches": r.Matches,
					"truncated": r.Truncated, "next_offset": r.NextOffset,
				}), nil
			}
		})
}

// resolveTaskFile 把相对路径解析到当前意图目录；绝对路径直接使用。
//
// 这里刻意不再限制在任务目录内：worker 的 Bash/PowerShell 本来就能读取主机
// 任意路径，限制 file_query 只会让“分析已落盘产物/平台配置/系统文件”多一次
// Copy-Item。越出任务目录的读取写审计日志，便于追责。
func (t *ToolSet) resolveTaskFile(ctx context.Context, p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("file_query 需要 path")
	}
	base := t.httpWorkDir
	if base == "" {
		base = workRootFrom(ctx)
	}
	if !filepath.IsAbs(p) {
		if base == "" {
			return "", fmt.Errorf("当前运行没有工作目录,file_query 不可用")
		}
		candidate := filepath.Join(base, p)
		if _, err := os.Stat(candidate); err == nil {
			p = candidate
		} else if taskRoot := t.taskWorkRoot(); taskRoot != "" {
			// 允许 `i2531/resp-*.bin` 这种相对任务根的写法。
			p = filepath.Join(taskRoot, p)
		} else {
			p = candidate
		}
	}
	p = filepath.Clean(p)
	if taskRoot := t.taskWorkRoot(); taskRoot != "" {
		if rel, err := filepath.Rel(taskRoot, p); err != nil || strings.HasPrefix(rel, "..") {
			log.Printf("[file_query] host read outside task: %s", p)
		}
	} else {
		log.Printf("[file_query] host read: %s", p)
	}
	return p, nil
}

// taskWorkRoot 返回允许访问的根:意图目录(i###)的父目录(任务目录);否则意图目录本身。
func (t *ToolSet) taskWorkRoot() string {
	dir := strings.TrimSpace(t.httpWorkDir)
	if dir == "" {
		return ""
	}
	base := filepath.Base(dir)
	if len(base) > 1 && base[0] == 'i' {
		if _, err := fmt.Sscanf(base[1:], "%d", new(int)); err == nil {
			return filepath.Dir(dir)
		}
	}
	return dir
}

// fileHashOf / rememberFileHash:一次意图内缓存内容哈希,供 info 判断"是否变化"。
func (t *ToolSet) fileHashOf(path string) (string, bool) {
	t.fileMu.Lock()
	defer t.fileMu.Unlock()
	h, ok := t.fileHashes[path]
	return h, ok
}

func (t *ToolSet) rememberFileHash(path, hash string) {
	t.fileMu.Lock()
	defer t.fileMu.Unlock()
	if t.fileHashes == nil {
		t.fileHashes = map[string]string{}
	}
	t.fileHashes[path] = hash
}

func jsonText(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // 单行 HTML/JS 里 < > & 保持可读，不转成 <
	_ = enc.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// fileQueryGlob 跨文件检索(替代 Select-String -Path *.js)——task 5 里 Get-Content 50 次
// / Select-String 48 次,而 file_query 只用了 3 次,主因就是它只支持单文件。
// 上限:40 个文件、每文件 8 条匹配。
func (t *ToolSet) fileQueryGlob(ctx context.Context, a fileQueryArgs) (string, error) {
	base := workRootFrom(ctx)
	if base == "" {
		base = t.taskWorkRoot()
	}
	if base == "" {
		return toolErrorf("当前运行没有工作目录,file_query 不可用"), nil
	}
	pattern := strings.TrimSpace(a.Path)
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(base, pattern)
	}
	files, err := filepath.Glob(pattern)
	if err != nil {
		return toolErrorf("通配符无效: " + err.Error()), nil
	}
	if len(files) == 0 {
		return jsonText(map[string]any{"pattern": a.Path, "files_scanned": 0, "note": "没有匹配的文件"}), nil
	}
	if len(files) > 40 {
		files = files[:40]
	}
	limit := a.Limit
	if limit <= 0 || limit > 20 {
		limit = 8
	}
	type fileHit struct {
		File    string            `json:"file"`
		Total   int               `json:"total_matches"`
		Matches []filequery.Match `json:"matches"`
	}
	var hits []fileHit
	total := 0
	for _, f := range files {
		full, rerr := filequery.Resolve(base, f)
		if rerr != nil {
			continue
		}
		data, _, rerr := filequery.Read(full)
		if rerr != nil {
			continue
		}
		r := filequery.Search(string(data), a.Pattern, a.IgnoreCase, 0, 0, limit)
		if r.Total == 0 {
			continue
		}
		total += r.Total
		hits = append(hits, fileHit{File: filepath.Base(full), Total: r.Total, Matches: r.Matches})
	}
	return jsonText(map[string]any{
		"pattern": a.Pattern, "files_scanned": len(files),
		"files_with_matches": len(hits), "total_matches": total, "results": hits,
	}), nil
}
