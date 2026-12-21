// fofa.go 把 FOFA 网络空间测绘接进平台：
//   - 系统配置里固定 apikey（fofa_key / fofa_email）；
//   - 「资产同步」页按 FOFA 语法查询（严格上限 2000 条），查询后可探活、存活的一键入库；
//   - 任务可调用 fofa_search 工具按语法查资产（可选探活+入库），供 FOFA 驱动的任务用。
//
// 探活口径：FOFA 结果自带 ip:port，直接对该 ip:port 做 TCP connect 探活（连接成功或 RST
// 都算存活），比 host_alive 试常见端口更精准。（移植自 ARTEX-INNA：原走任务隧道感知的
// credDial，此处直连拨号；将来移植隧道子系统时接回任务出口。）
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jaykwok/artex/agent"
	"github.com/jaykwok/artex/db"
	"github.com/jaykwok/artex/fofa"

	einotool "github.com/cloudwego/eino/components/tool"
)

const (
	settingFofaKey   = "fofa_key"
	settingFofaEmail = "fofa_email"

	fofaProbeTimeout = 6 * time.Second
	fofaProbeThreads = 64
)

// setOrDeleteSetting 非空则写入,空串则删除该设置行(真正的"删除 key"而非存空值)。
func (s *Server) setOrDeleteSetting(key, value string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return s.m.pg.DeleteSetting(key)
	}
	return s.m.pg.SetSetting(key, v)
}

// fofaKey 读取系统固定的 FOFA apikey。
func (s *Server) fofaKey() string {
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	v, _, _ := s.m.pg.GetSetting(settingFofaKey)
	return strings.TrimSpace(v)
}

func (s *Server) fofaEmail() string {
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	v, _, _ := s.m.pg.GetSetting(settingFofaEmail)
	return strings.TrimSpace(v)
}

// fofaClient 用系统 key 构造 FOFA 客户端；未配置时返回可读错误。
func (s *Server) fofaClient() (*fofa.Client, error) {
	key := s.fofaKey()
	if key == "" {
		return nil, fmt.Errorf("FOFA apikey 未配置：请在「系统配置」中填写 FOFA key")
	}
	return fofa.New(key, s.fofaEmail())
}

// ---------------- 查询 ----------------

// fofaSearch 按语法查询 FOFA，最多 2000 条（fofa.MaxResults 严格限制）。
// 不探活、不入库——纯查询，供前端工作台展示预览。
func (s *Server) fofaSearch(ctx context.Context, query string, full bool) ([]fofa.Record, error) {
	cl, err := s.fofaClient()
	if err != nil {
		return nil, err
	}
	return cl.Search(ctx, query, nil, full)
}

// fofaSearchHandler 是 POST /api/fofa/search：body {query, full}。
func (s *Server) fofaSearchHandler(w http.ResponseWriter, r *http.Request) {
	var a struct {
		Query string `json:"query"`
		Full  bool   `json:"full"`
	}
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, 400, "请求体 JSON 解析失败: "+err.Error())
		return
	}
	if strings.TrimSpace(a.Query) == "" {
		writeErr(w, 400, "query(FOFA 搜索语法)必填")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	recs, err := s.fofaSearch(ctx, a.Query, a.Full)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	log.Printf("[fofa] search query=%q results=%d", a.Query, len(recs))
	writeJSON(w, 200, map[string]any{"query": a.Query, "count": len(recs), "records": recs, "limit": fofa.MaxResults})
}

// ---------------- 探活 ----------------

// fofaProbeHandler 是 POST /api/fofa/probe：body {records:[...]}，对每条记录的实际
// ip:port 做 TCP 探活，返回存活子集（保持原顺序）。供资产同步页"探活"按钮用。
func (s *Server) fofaProbeHandler(w http.ResponseWriter, r *http.Request) {
	var a struct {
		Records []fofa.Record `json:"records"`
	}
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, 400, "请求体 JSON 解析失败: "+err.Error())
		return
	}
	if len(a.Records) == 0 {
		writeErr(w, 400, "records 为空")
		return
	}
	if len(a.Records) > fofa.MaxResults {
		writeErr(w, 400, fmt.Sprintf("单次探活最多 %d 条", fofa.MaxResults))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	alive := s.fofaProbeTargets(ctx, a.Records)
	writeJSON(w, 200, map[string]any{
		"probed": len(a.Records), "alive_count": len(alive), "records": alive,
	})
}

// fofaProbeTargets 对 FOFA 记录里的具体 ip:port 做 TCP 探活，返回存活记录（保持原顺序）。
// 空 ip 回退用 host 解析；端口 0 用协议的默认端口。走任务出口 dial（无任务=直连）。
func (s *Server) fofaProbeTargets(ctx context.Context, recs []fofa.Record) []fofa.Record {
	if len(recs) == 0 {
		return nil
	}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	alive := make([]fofa.Record, 0, len(recs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, fofaProbeThreads)
	for _, rec := range recs {
		host, port := probeAddrOf(rec)
		if host == "" {
			continue
		}
		wg.Add(1)
		go func(rec fofa.Record, host string, port int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, fofaProbeTimeout)
			defer cancel()
			if tcpAlive(pctx, dial, host, port) {
				mu.Lock()
				alive = append(alive, rec)
				mu.Unlock()
			}
		}(rec, host, port)
	}
	wg.Wait()
	// 按原始顺序排序，保持与查询结果一致（goroutine 完成顺序不定）。
	order := map[string]int{}
	for i, rec := range recs {
		order[rec.Host+"|"+rec.IP] = i
	}
	sort.SliceStable(alive, func(i, j int) bool {
		return order[alive[i].Host+"|"+alive[i].IP] < order[alive[j].Host+"|"+alive[j].IP]
	})
	return alive
}

// probeAddrOf 从 FOFA 记录取 (host, port)。ip 优先，host 兜底；端口 0 时按协议取默认。
func probeAddrOf(rec fofa.Record) (string, int) {
	host := strings.TrimSpace(rec.IP)
	if host == "" {
		host = hostFromFOFAHost(rec.Host)
	}
	port := rec.Port
	if port <= 0 {
		port = defaultPortForProto(rec.Protocol)
	}
	return host, port
}

// hostFromFOFAHost 从 FOFA 的 host 字段(可能是 host:port 或 URL)取主机名。
func hostFromFOFAHost(h string) string {
	h = strings.TrimSpace(h)
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func defaultPortForProto(proto string) int {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https":
		return 443
	case "http":
		return 80
	case "ssh":
		return 22
	case "ftp":
		return 21
	case "mysql":
		return 3306
	case "redis":
		return 6379
	case "mssql":
		return 1433
	case "postgresql", "postgres":
		return 5432
	}
	return 80
}

// tcpAlive 对 host:port 做一次 TCP connect；连接成功或 RST(对端回包)都算存活。
func tcpAlive(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int) bool {
	if port <= 0 {
		return false
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil {
		_ = conn.Close()
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "refused") || strings.Contains(low, "actively refused")
}

// ---------------- 入库 ----------------

// fofaRecordToAsset 把一条 FOFA 记录转成 insert_assets 能接受的资产项。
// 有 domain 且非 IP 的走 subdomain；否则按 protocol 决定 service(HTTP) / service(其他)。
func fofaRecordToAsset(rec fofa.Record) map[string]any {
	host := strings.TrimSpace(rec.IP)
	if host == "" {
		host = hostFromFOFAHost(rec.Host)
	}
	domain := strings.TrimSpace(rec.Domain)
	port := rec.Port
	if port <= 0 {
		port = defaultPortForProto(rec.Protocol)
	}
	// HTTP(S) 服务:有可访问 URL。
	proto := strings.ToLower(strings.TrimSpace(rec.Protocol))
	if proto == "http" || proto == "https" || (proto == "" && (port == 80 || port == 443 || port == 8080 || port == 8443)) {
		scheme := proto
		if scheme == "" {
			if port == 443 || port == 8443 {
				scheme = "https"
			} else {
				scheme = "http"
			}
		}
		u := scheme + "://" + host
		if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
			u += ":" + strconv.Itoa(port)
		}
		return map[string]any{
			"type": "service", "url": u, "ip": host,
			"page_title": rec.Title, "technologies": techFromServer(rec.Server),
		}
	}
	// 非 HTTP:service(其他)。
	return map[string]any{
		"type": "service", "service_name": firstNonEmpty(proto, "unknown"),
		"ip": host, "port": port, "domain": domain,
	}
}

func techFromServer(server string) []string {
	if strings.TrimSpace(server) == "" {
		return nil
	}
	return []string{strings.TrimSpace(server)}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// fofaImportHandler 是 POST /api/fofa/import：body {records:[...]}，把（通常是探活后存活的）
// 记录入库为资产。复用 AssetStore 的 Upsert 族，与 insert_assets 同一套粒度。
func (s *Server) fofaImportHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.Assets() == nil {
		writeErr(w, 503, "资产库未就绪")
		return
	}
	var a struct {
		Records []fofa.Record `json:"records"`
		TaskID  int64         `json:"task_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, 400, "请求体 JSON 解析失败: "+err.Error())
		return
	}
	if len(a.Records) == 0 {
		writeErr(w, 400, "records 为空")
		return
	}
	if len(a.Records) > fofa.MaxResults {
		writeErr(w, 400, fmt.Sprintf("单次入库最多 %d 条", fofa.MaxResults))
		return
	}
	as := s.m.Assets()
	inserted, skipped := 0, 0
	for _, rec := range a.Records {
		item := fofaRecordToAsset(rec)
		var err error
		if url, _ := item["url"].(string); url != "" {
			_, err = as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL: url, IP: str(item["ip"]), PageTitle: str(item["page_title"]),
				Technologies: strs(item["technologies"]), TaskID: a.TaskID,
			})
		} else {
			_, err = as.UpsertOtherService(db.UpsertOtherServiceReq{
				IP: str(item["ip"]), Domain: str(item["domain"]), Port: toInt(item["port"]),
				ServiceName: str(item["service_name"]), TaskID: a.TaskID,
			})
		}
		if err != nil {
			skipped++
			continue
		}
		inserted++
	}
	log.Printf("[fofa] import records=%d inserted=%d skipped=%d", len(a.Records), inserted, skipped)
	writeJSON(w, 200, map[string]any{"inserted": inserted, "skipped": skipped, "total": len(a.Records)})
}

func str(v any) string { s, _ := v.(string); return s }
func strs(v any) []string {
	out, _ := v.([]string)
	return out
}
func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		return int(n)
	}
	return 0
}

// ---------------- Agent 工具 ----------------

// fofaSearchTool 是任务可调用的 FOFA 查询工具：按语法查资产，可选探活 + 入库。
func (s *Server) fofaSearchTool() einotool.BaseTool {
	desc := "【资产发现·FOFA】用系统配置的 FOFA apikey 按【FOFA 搜索语法】查询网络空间资产（最多返回 " + strconv.Itoa(fofa.MaxResults) + " 条）。" +
		"适合任务目标只给了线索（公司名/证书/banner/CVE 指纹）需自行发现资产时。\n" +
		"query 用 FOFA 语法，如 `domain=\"example.com\"`、`app=\"Apache\" && country=\"CN\"`、`cert=\"example.com\"`、`icon_hash=\"-1234\"`。\n" +
		"probe=true 时对结果做存活探测（TCP 连其实际端口），只留存活资产；import=true 时把存活资产入库（需 probe=true 才有意义，否则全量入库）。\n" +
		"返回 {count, alive_count, records}。**先预览结果、确认再 import**，避免把无关资产灌进图。"
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"query":  strParam("FOFA 搜索语法（必填）"),
			"full":   map[string]any{"type": "boolean", "description": "true=取一年以外全部数据（默认 true）；false=仅近一年"},
			"probe":  map[string]any{"type": "boolean", "description": "是否对结果做 TCP 存活探测（默认 false）"},
			"import": map[string]any{"type": "boolean", "description": "是否把存活资产入库（默认 false；建议先 probe 预览）"},
		},
		"required": []any{"query"},
	}
	return wrTool("fofa_search", desc, schema, func(ctx context.Context, in json.RawMessage) (string, error) {
		var a struct {
			Query  string `json:"query"`
			Full   *bool  `json:"full"`
			Probe  bool   `json:"probe"`
			Import bool   `json:"import"`
		}
		_ = json.Unmarshal(in, &a)
		if strings.TrimSpace(a.Query) == "" {
			return jsonResult(map[string]any{"error": "query(FOFA 搜索语法)必填"})
		}
		full := true
		if a.Full != nil {
			full = *a.Full
		}
		runCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		recs, err := s.fofaSearch(runCtx, a.Query, full)
		if err != nil {
			return jsonResult(map[string]any{"error": err.Error()})
		}
		out := map[string]any{"query": a.Query, "count": len(recs), "limit": fofa.MaxResults}
		result := recs
		if a.Probe {
			result = s.fofaProbeTargets(runCtx, recs)
			out["alive_count"] = len(result)
			out["probed"] = len(recs)
		}
		if a.Import && len(result) > 0 {
			ri := agent.RunInfoFrom(ctx)
			ins, skip := s.fofaImportRecords(result, ri.TaskID)
			out["imported"] = ins
			out["skipped"] = skip
		}
		out["records"] = result
		return jsonResult(out)
	})
}

// fofaImportRecords 把记录入库为资产，返回 (入库数, 跳过数)。任务上下文时资产归属任务。
func (s *Server) fofaImportRecords(recs []fofa.Record, taskID int64) (int, int) {
	as := s.m.Assets()
	ins, skip := 0, 0
	for _, rec := range recs {
		item := fofaRecordToAsset(rec)
		var err error
		if url, _ := item["url"].(string); url != "" {
			_, err = as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL: url, IP: str(item["ip"]), PageTitle: str(item["page_title"]),
				Technologies: strs(item["technologies"]), TaskID: taskID,
			})
		} else {
			_, err = as.UpsertOtherService(db.UpsertOtherServiceReq{
				IP: str(item["ip"]), Domain: str(item["domain"]), Port: toInt(item["port"]),
				ServiceName: str(item["service_name"]), TaskID: taskID,
			})
		}
		if err != nil {
			skip++
			continue
		}
		ins++
	}
	return ins, skip
}

// seedFofaTool 把 fofa_search seed 进 tools 表，默认绑 worker/planner/mainagent（任务可调用）。
// 未配置 key 时工具照常存在，调用时返回「未配置」提示，而不是让模型找不到工具。
func (s *Server) seedFofaTool() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	bindings, _ := json.Marshal([]string{"worker", "planner", "mainagent"})
	t := s.fofaSearchTool()
	name, desc, schemaMap := agent.ToolMeta(t)
	schema, _ := json.Marshal(schemaMap)
	if err := s.m.pg.SeedTool(name, desc, schema, bindings); err != nil {
		log.Printf("[tools] seed %s 失败: %s", name, err)
	}
}
