// Package fofa 是 FOFA 网络空间测绘 API 的极薄客户端。
//
// 参考 https://fofa.info/api：GET /api/v1/search/all?key=&qbase64=&fields=&page=&size=
//   - qbase64 是 FOFA 搜索语法的 base64；
//   - 返回 {"error":bool,"errmsg":"","size":总数,"results":[["列1","列2",...],...]}，
//     results 是二维数组，列顺序 = fields 顺序；
//   - 注意：key 无效时 HTTP 仍是 200，但 body.error=true，必须解析 error 字段。
//
// 平台只做「按语法查询 + 取回指定字段」，不实现语法构造、不做绕过/翻墙等；结果
// 上限在调用方严格限制（见 MaxResults）。
package fofa

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// MaxResults 是单次查询严格上限（用户要求最多 2000 条）。无论翻多少页，
// 累计结果条数不得超过此上限。
const MaxResults = 2000

// pageSize 是单页请求条数（FOFA 各会员等级单页上限不同，取 1000 较稳）。
const pageSize = 1000

// DefaultFields 是平台默认取的字段：host(host:port)、ip、port、protocol、domain、title、server。
// 与 FOFA results 列顺序一一对应。
var DefaultFields = []string{"host", "ip", "port", "protocol", "domain", "title", "server"}

// Client 访问 FOFA API。
type Client struct {
	key     string
	email   string // 旧版 API 需要 email；新版可空
	hc      *http.Client
	baseURL string
}

// New 构造客户端。key 必填；email 仅旧版 API 需要（新版留空）。
func New(key, email string) (*Client, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, fmt.Errorf("FOFA API key 未配置")
	}
	return &Client{
		key:     key,
		email:   strings.TrimSpace(email),
		hc:      &http.Client{Timeout: 30 * time.Second},
		baseURL: "https://fofa.info/api/v1/search/all",
	}, nil
}

// Record 是一条 FOFA 结果（已按 fields 映射成具名字段）。
type Record struct {
	Host     string `json:"host"` // host:port 或 URL
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // http/https/ssh 等
	Domain   string `json:"domain"`
	Title    string `json:"title"`
	Server   string `json:"server"`
}

// Search 按 FOFA 语法查询，返回最多 MaxResults 条结果（分页累加）。
// query 是明文 FOFA 语法（内部 base64）；fields 为空用 DefaultFields。
// full=true 取一年以外全部数据（省流量时可传 false）。
func (c *Client) Search(ctx context.Context, query string, fields []string, full bool) ([]Record, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, fmt.Errorf("FOFA 搜索语法为空")
	}
	if len(fields) == 0 {
		fields = DefaultFields
	}
	qbase64 := base64.StdEncoding.EncodeToString([]byte(query))
	fieldStr := strings.Join(fields, ",")

	var out []Record
	for page := 1; len(out) < MaxResults; page++ {
		recs, total, err := c.searchPage(ctx, qbase64, fieldStr, page, full)
		if err != nil {
			return out, err
		}
		if len(recs) == 0 {
			break
		}
		for _, r := range recs {
			if len(out) >= MaxResults {
				break
			}
			out = append(out, r)
		}
		// 已取回全部 / 翻到头 / 单页不满 => 停止。
		if len(recs) < pageSize || len(out) >= total {
			break
		}
	}
	return out, nil
}

// searchPage 取一页。返回 (本页记录, 匹配总数, 错误)。
func (c *Client) searchPage(ctx context.Context, qbase64, fields string, page int, full bool) ([]Record, int, error) {
	q := url.Values{}
	q.Set("key", c.key)
	if c.email != "" {
		q.Set("email", c.email)
	}
	q.Set("qbase64", qbase64)
	q.Set("fields", fields)
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(pageSize))
	q.Set("full", strconv.FormatBool(full))
	u := c.baseURL + "?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("连接 FOFA 失败: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("读取 FOFA 响应失败: %w", err)
	}
	// FOFA 约定：HTTP 200 也可能是错误（key 无效/限流），以 body.error 为准。
	var body struct {
		Error   bool                `json:"error"`
		ErrMsg  string              `json:"errmsg"`
		Size    int                 `json:"size"`
		Results [][]json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		if resp.StatusCode != http.StatusOK {
			return nil, 0, fmt.Errorf("FOFA 返回 %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		return nil, 0, fmt.Errorf("解析 FOFA 响应失败: %w", err)
	}
	if body.Error {
		msg := strings.TrimSpace(body.ErrMsg)
		if msg == "" {
			msg = "未知错误"
		}
		return nil, 0, fmt.Errorf("FOFA 查询失败: %s", msg)
	}
	// fields 顺序：host,ip,port,protocol,domain,title,server
	recs := make([]Record, 0, len(body.Results))
	for _, row := range body.Results {
		if len(row) < 2 {
			continue
		}
		rec := Record{
			Host:     rawStr(row, 0),
			IP:       rawStr(row, 1),
			Port:     rawInt(row, 2),
			Protocol: rawStr(row, 3),
			Domain:   rawStr(row, 4),
			Title:    rawStr(row, 5),
			Server:   rawStr(row, 6),
		}
		recs = append(recs, rec)
	}
	return recs, body.Size, nil
}

// rawStr 把 JSON 字符串字段取值（FOFA 有些字段是字符串、有些是数字）。
func rawStr(row []json.RawMessage, i int) string {
	if i >= len(row) {
		return ""
	}
	var s string
	if json.Unmarshal(row[i], &s) == nil {
		return strings.TrimSpace(s)
	}
	// 数字/其他类型统一转字符串。
	return strings.Trim(strings.TrimSpace(string(row[i])), `"`)
}

// rawInt 把 JSON 字段取成 int。
func rawInt(row []json.RawMessage, i int) int {
	if i >= len(row) {
		return 0
	}
	var n int
	if json.Unmarshal(row[i], &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(row[i], &s) == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return v
		}
	}
	return 0
}
