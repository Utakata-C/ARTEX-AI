package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/cloudwego/eino/adk"
	einotool "github.com/cloudwego/eino/components/tool"
	"github.com/jaykwok/artex/agent/chainskel"
	"github.com/jaykwok/artex/db"
	einotools "github.com/jaykwok/artex/internal/einoruntime/tools"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	as              *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs              *db.CompanyStore // company store (optional)
	ts              *db.ExplorationStore
	worker          string
	taskID          int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	// multiTarget = 本任务为多目标模式:单点成功不得收官,prove_goal 只接受逐目标 goal,
	// 且 abandoned(不可达已关闭)与 met 一样计入「已收敛」。由任务行 target_mode 驱动。
	multiTarget bool
	// taskTargets 是多目标任务的权威目标清单(已按根域归并)。用于:意图归属校验
	// (add_intent.target 必须命中清单)、态势里的逐目标进度/焦点目标。空 = 非多目标
	// 或目标集尚未声明。
	taskTargets []string
	// declareTargets, if set, is the set_targets backend (group by root, persist on the
	// task, create per-target goals, register task scope). Wired by the planner.
	declareTargets func(raw []string, confidence float64, reason string) (int, error)
	writes         WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// httpWorkDir is where oversized http_request response bodies are spilled.
	// Wired per-run by the worker (intent dir); chat agents fall back to the
	// work root on ctx (see workroot.go).
	httpWorkDir string
	// httpUA, if set, resolves the task-stable User-Agent for http_request
	// (same value Bash exports); nil = cover.UA.
	httpUA func(taskID int64) string
	// httpProxy is the task egress proxy used by http_request/js_extract when
	// the caller doesn't pass an explicit proxy. Empty = direct.
	httpProxy string
	// taskDial, if set, routes port_scan's raw TCP dials through the task
	// tunnel (engine wiring); nil = direct dial. Ported from ARTEX-INNA where
	// it was tunnel-aware; the tunnel subsystem lands later.
	taskDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// fileMu/fileHashes cache per-file content hashes within one run so
	// file_query mode=info can report "changed" without re-reading.
	fileMu     sync.Mutex
	fileHashes map[string]string
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// SetMultiTarget marks this ToolSet's task as multi-target: one goal per target,
// single-target success must not complete the task.
func (t *ToolSet) SetMultiTarget(v bool) { t.multiTarget = v }

// SetTaskTargets wires the task's authoritative target list (multi-target mode).
// Read by add_intent's per-target attribution and by the multi_target overview.
func (t *ToolSet) SetTaskTargets(targets []string) {
	t.taskTargets = db.NormalizeTargets(targets)
}

// SetDeclareTargets wires the set_targets backend (declared after reconnaissance
// when the task was created without an explicit target list, e.g. FOFA-driven).
func (t *ToolSet) SetDeclareTargets(fn func([]string, float64, string) (int, error)) {
	t.declareTargets = fn
}

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "事实1 资产25 漏洞0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("事实%d 资产%d 漏洞%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetHTTPProxy wires the task egress proxy used by http_request/js_extract.
func (t *ToolSet) SetHTTPProxy(proxy string) { t.httpProxy = strings.TrimSpace(proxy) }

// SetTaskDial wires the task-tunnel-aware raw TCP dialer used by port_scan.
// nil (default) = direct dial.
func (t *ToolSet) SetTaskDial(fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	t.taskDial = fn
}

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []einotool.BaseTool) []einotool.BaseTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[einotools.ToolName(tool)] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

func (t *ToolSet) GraphOverviewTool() einotool.BaseTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() einotool.BaseTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() einotool.BaseTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() einotool.BaseTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() einotool.BaseTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() einotool.BaseTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() einotool.BaseTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func toolText(s string) string { return s }

func toolErrorf(msg string) string { return "Error: " + msg }

func readTool(name, desc string, schemaMap map[string]any, run func(context.Context, json.RawMessage) (string, error)) einotool.BaseTool {
	return einotools.NewFuncTool(name, desc, schemaMap, true, true, func(ctx context.Context, in string) (string, error) {
		return run(ctx, json.RawMessage(in))
	})
}

func writeTool(name, desc string, schemaMap map[string]any, run func(context.Context, json.RawMessage) (string, error)) einotool.BaseTool {
	return einotools.NewFuncTool(name, desc, schemaMap, false, false, func(ctx context.Context, in string) (string, error) {
		return run(ctx, json.RawMessage(in))
	})
}

func (t *ToolSet) readExpTool(name, desc string, schemaMap map[string]any, run func(context.Context, json.RawMessage) (string, error)) einotool.BaseTool {
	return readTool(name, desc, schemaMap, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schemaMap map[string]any, run func(context.Context, json.RawMessage) (string, error)) einotool.BaseTool {
	return writeTool(name, desc, schemaMap, t.needExploration(name, run))
}

func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (string, error)) func(context.Context, json.RawMessage) (string, error) {
	return func(ctx context.Context, in json.RawMessage) (string, error) {
		if t.ts == nil {
			return toolErrorf(name + " 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。"), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return toolErrorf(err.Error()), nil
	}
	return toolText(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() einotool.BaseTool {
	return t.readExpTool("graph_overview",
		"(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。规划时先调它。",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (string, error) {
			return jsonResult(t.graphOverviewData(ctx))
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData(ctx context.Context) map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
	}
	out["goals"] = gsum
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled(ctx) && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// done_intents_total：已结束意图（done/blocked/exhausted）总数，与 recent_done_intents
	// 平行命名——后者只是它的最新窗口截断视图。两键并排即自描述："看到的是 N/总数"，
	// 让 planner 去重时别把"没显示"当成"没派过"，无需在提示词里另行解释。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	out["findings_total"] = len(vulnNodes)             // 确认漏洞总数（目标判定看它）；明细见 finding_list（最新一窗）
	out["facts"] = len(factNodes)                      // 探索事实/结论数（含否定结论）
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, from_intent?}：from_intent 是产生本漏洞的意图。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		// confidence 带进概览：让规划者一眼看出哪条结论只是 inferred（尤其否定结论
		// 别当铁案）；inferred 追加"(待复核)"标记，提示可用 confirm_fact 复核升级。
		// evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				if c == FactConfidenceInferred {
					c += "(待复核)"
				}
				m["confidence"] = c
			}
			// 失败模式全局收敛：chain_dead=true 的事实带适用面信息透出，规划者据此
			// 对同族目标跳过该链。chain_desc 一句话描述适用面，chain_scope=global/family。
			if dead, ok := fp["chain_dead"].(bool); ok && dead {
				m["chain_dead"] = true
				if d, ok := fp["chain_desc"].(string); ok && d != "" {
					m["chain_desc"] = d
				}
				if s, ok := fp["chain_scope"].(string); ok && s != "" {
					m["chain_scope"] = s
				}
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// cold-digest §6.2: 按资产收敛方向的冷区目录 [{asset, asset_id?, digest_ids}]——
	// 展开某资产条目用 expand_index(asset_id)。
	if cidx := t.coldIndexOverview(); len(cidx) > 0 {
		out["cold_index"] = cidx
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if scopes, err := t.as.ListTaskScopeWithSources(t.taskID); err == nil {
				items := make([]map[string]any, 0, len(scopes))
				for _, scope := range scopes {
					item := map[string]any{"kind": scope.Kind, "task_id": scope.TaskID, "source": scope.Source, "reason": scope.Reason, "domain": scope.Domain, "net": scope.Net, "value": scope.Value}
					if scope.CompanyID != nil && t.cs != nil {
						item["company_id"] = *scope.CompanyID
						item["company_name"] = scope.CompanyName
						if rules, err := t.cs.GetScope(*scope.CompanyID); err == nil {
							companyScope := make([]map[string]any, 0, len(rules))
							keywords := []string{}
							for _, rule := range rules {
								companyScope = append(companyScope, map[string]any{"kind": rule.Kind, "value": rule.Raw, "reason": rule.Reason})
								if rule.Kind == "keyword" {
									keywords = append(keywords, rule.Raw)
								}
							}
							item["company_scope"] = companyScope
							item["company_keywords"] = keywords
						}
					}
					items = append(items, item)
				}
				m["scope"] = items
			}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产【通常不调用list_untested_assets，按照任务推进即可】；"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "范围未锚定"
					} else {
						m["pct"] = cov.Pct
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
				// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	// 多目标任务:逐目标进度 + 焦点目标。让规划者按「一次只推进一个目标」的节奏
	// 分配预算，而不是把整批无关企业的资产当成一个面来串联。
	if t.multiTarget && len(t.taskTargets) > 0 {
		if mt := t.multiTargetOverview(); mt != nil {
			out["multi_target"] = mt
		}
	}
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	// confidence 必须随节点一起回传：record_fact 的节点 state 恒为 "confirmed"，
	// 真正的可信度只存在 payload 里。此前 list_facts 只给 state，分页查旧事实时
	// 一条被自动降级的 inferred 阴性结论看起来与已坐实的结论完全一样，规划者会
	// 把死路当定论。inferred 追加"(待复核)"标记，与 graph_overview 同一措辞。
	if c, ok := p["confidence"].(string); ok && c != "" {
		if strings.EqualFold(c, FactConfidenceInferred) {
			c += "(待复核)"
		}
		m["confidence"] = c
	}
	// has_detail：告诉模型「这条还有更长的 detail 可下钻」。没有这个标记，模型
	// 不知道哪条值得调 node_detail，只能全信摘要或盲试。
	if d, ok := p["detail"].(string); ok && strings.TrimSpace(d) != "" {
		m["has_detail"] = true
	}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

func (t *ToolSet) listFindings() einotool.BaseTool {
	return t.readExpTool("list_findings", "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/inherited=true 且只读。这里只含漏洞；普通探索事实用 list_facts，详情用 node_detail(id)。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (string, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return toolErrorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() einotool.BaseTool {
	return t.readExpTool("list_facts", "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。",
		obj(map[string]any{
			"limit":  intp("返回条数，默认 20，上限 100"),
			"before": intp("分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页"),
			"q":      str("按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤"),
		}),
		func(_ context.Context, in json.RawMessage) (string, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return toolErrorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() einotool.BaseTool {
	return t.readExpTool("node_detail", "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/graph_overview 返回的探索节点 id；资产请用 list_assets/asset_neighbors。",
		obj(map[string]any{"id": idp("探索图节点 id(非资产 id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return toolErrorf("id 必填"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return toolErrorf(err.Error()), nil
			}
			if n == nil {
				return toolErrorf(fmt.Sprintf("未找到探索节点 %d。若你想查的是资产，请用 list_assets / asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return toolErrorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
type intentItem struct {
	Summary   string            `json:"summary"`
	Target    string            `json:"target"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
	// ChainTags 是 L3 反问骨架的路由标签:取值 ∈ chainskel.Categories,至多 2 个。
	ChainTags []string `json:"chain_tags"`
}

// assetValue 返回资产最可人类定位的标识(URL 带方法 / 域名:端口 / IP:端口 / 名称)。
func assetValue(a *db.Asset) string {
	switch {
	case a.URL != "":
		if a.Method != "" {
			return a.Method + " " + a.URL // 接口：带上 HTTP 方法
		}
		return a.URL
	case a.Domain != "":
		if a.Port != nil {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		return a.Domain
	case a.IP != "":
		if a.Port != nil {
			return fmt.Sprintf("%s:%d", a.IP, *a.Port)
		}
		return a.IP
	case a.AppName != "":
		return a.AppName
	case a.ServiceName != "":
		return a.ServiceName
	}
	return ""
}

// compactIntentAssets 把资产记录精简成「worker 定位目标所需」的最小字段集。
//
// 为什么不直接注入完整资产 JSON：完整记录有几十个字段（technologies / open_ports /
// bound_domains / icp / app_description / favicon / content_length / ...），
// 对一个"打哪个 URL、哪个端口"的意图来说绝大多数无关。实测 5 个资产全量约 1800 tok，
// 精简后约 250 tok。worker 需要更细的字段时可以用 list_assets(id=…) 按需取。
func compactIntentAssets(assets []*db.Asset) []map[string]any {
	out := make([]map[string]any, 0, len(assets))
	for _, a := range assets {
		if a == nil {
			continue
		}
		m := map[string]any{"id": a.ID, "type": a.Type}
		if v := assetValue(a); v != "" {
			m["target"] = v
		}
		if a.Method != "" {
			m["method"] = a.Method
		}
		if a.Port != nil {
			m["port"] = *a.Port
		}
		if a.ServiceName != "" {
			m["service"] = a.ServiceName
		}
		// 技术栈必须保留：它直接决定该用哪种打法（shiro→反序列化、php→文件包含、
		// nginx→路径解析漏洞）。砍掉会让 worker 看不到"这个站是什么"，只能先去查，
		// 反而多一轮往返。只保留技术名，不带宽度的完整记录。
		if len(a.Technologies) > 0 {
			m["technologies"] = a.Technologies
		}
		if a.StatusCode != nil {
			m["status_code"] = *a.StatusCode
		}
		if a.PageTitle != "" {
			m["title"] = a.PageTitle
		}
		out = append(out, m)
	}
	return out
}

// addOneIntent 创建一条意图节点并连上游血缘，返回 id。
// 约束：意图只能锚在已确认知识上——每个 parent_id 必须是已存在的 fact/finding
// 节点（不能挂在别的意图/目标/提示上）。顶层全新方向留空 parent_ids，兜底连 origin fact。
// 这样"每个意图都连到 fact 节点、且是发现驱动而非凭空规划"从创建路径上被强制。
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 不存在于本任务或直接关联任务：parent_ids 必须是已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 是 %q 节点，不能作为意图锚点：意图只能锚在已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；顶层全新方向请留空 parent_ids", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// 多目标任务:每条意图必须归属清单里的某一个目标。资产的归属由资产主机名
	// (domain/root_domain/ip/url)匹配目标得到；资产跨目标、或资产不在任何目标
	// 范围内，直接拒绝——跨目标组合是多目标任务的硬红线，必须在派活前拦住。
	target := strings.TrimSpace(it.Target)
	if t.multiTarget && len(t.taskTargets) > 0 {
		if target != "" {
			matched, ok := mtTargetInList(t.taskTargets, target)
			if !ok {
				return 0, fmt.Errorf("target %q 不在本任务目标清单内：多目标任务里每条意图必须归属清单中的某一个目标，不得跨目标", target)
			}
			target = matched
		}
		if len(anchors) > 0 && t.as != nil {
			if assets, err := t.as.GetByIDs(anchors); err == nil && len(assets) > 0 {
				resolved, ok := mtResolveAssetTargets(t.taskTargets, assets)
				if !ok {
					return 0, fmt.Errorf("asset_ids 里有资产不属于本任务的任何目标：多目标模式下只能对本任务目标范围内的资产派意图（越界资产请先登记归属或用 add_task_scope 纳入）")
				}
				if len(resolved) > 1 {
					return 0, fmt.Errorf("asset_ids 跨了多个目标（%s）：多目标任务里禁止跨目标组合，请按目标拆成多条意图", strings.Join(resolved, "、"))
				}
				if target == "" {
					target = resolved[0]
				} else if mtNormalizeTarget(target) != mtNormalizeTarget(resolved[0]) {
					return 0, fmt.Errorf("意图声明的 target=%s 与 asset_ids 归属的目标 %s 不一致", target, resolved[0])
				}
			}
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if target != "" {
		payload["target"] = target
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	// chain_tags(L3 反问骨架路由标签):取值 ∈ chainskel.Categories,至多 2 个。
	// 非法值直接拒绝(规划者的笔误要当场可见,不能静默吞掉——骨架注入靠它路由)。
	tags := chainskel.NormalizeChainTags(it.ChainTags)
	if err := chainskel.ValidateChainTags(tags); err != nil {
		return 0, err
	}
	if len(tags) > 0 {
		payload["chain_tags"] = tags
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() einotool.BaseTool {
	return t.writeExpTool("add_intent", "生成【探索方向】写入 frontier，并连入探索链路。意图是开放的探索方向，不是固定类型——用 summary 一句话自由描述要探索/验证/利用什么。\n"+
		"★优先批量：一轮筛出的多个新方向放进 intents 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。单条则省略 intents 直接给顶层 summary。",
		obj(map[string]any{
			"intents":    map[string]any{"type": "array", "description": "【优先用这个】要新增的探索方向数组，按顺序处理。每个元素字段同下方顶层字段（summary/asset_ids/parent_ids/priority/chain_tags）。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":    str("[单条] 一句话描述这个探索方向：做什么+为什么。已写清方向即可，不依赖资产 id。"),
			"target":     str("【多目标任务必填】本意图归属的目标（必须原样等于任务目标清单里的某一项）。多目标模式下各目标彼此独立、来自不同企业：意图只能服务一个目标，asset_ids 的资产也必须都属于该目标；跨目标的组合链会被拒绝。"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "本方向要测试/攻击的【目标资产 id】（**尽量传**，0/1/多个；是 list_assets 返回的资产 id，不是探索节点 id）：这条探索方向针对哪些资产（站点/接口/参数/主机等）。只要方向围绕某些具体资产就务必传上——它是「这条探索打哪些目标」的结构化标记，用于覆盖去重、把意图连入资产链路。仅当纯全局侦察、确实没有具体目标资产时才留空。"},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "上游锚点 id（可选，0/1/多个）：本方向由哪些【已确认的事实(fact)/发现(finding)】综合得出。**只能填已存在的 fact/finding 节点 id,不能填意图/目标/提示**——意图必须锚在已确认知识上,发现驱动而非凭空规划。多个事实共同产生一个新意图就传多个;顶层全新侦察方向请留空（会自动挂到任务起点 origin fact）。"},
			"priority":   intp("优先级 0-10，默认5"),
			"chain_tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "攻击面链标签（可选，1-2 个，取值仅限 web/ad/app/priv/pwn/recon/rev/pivot/meta）：按该方向的主要攻击面打标，引擎据此给执行 worker 注入对应场景的反问决策骨架（场景→判据→转向）。拿不准按关键词选（sql/注入→web、域/kerberos→ad、提权→priv、隧道/代理/横向→pivot、逆向/脱壳→rev、堆/栈/ctf→pwn、侦察/指纹→recon、apk/frida/小程序→app）；实在拿不准留空，引擎按 summary 关键词自动匹配。"},
		}),
		func(_ context.Context, in json.RawMessage) (string, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return toolErrorf(e), nil
				}
				return toolText(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() einotool.BaseTool {
	return t.readExpTool("list_goals", "列出本任务的目标节点及其状态（open/met），用于判断是否达成。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (string, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

// setTargetsTool 让规划者在侦察确定目标集后声明多目标任务的目标(按根域名归并)。
func (t *ToolSet) setTargetsTool() einotool.BaseTool {
	return t.writeExpTool("set_targets",
		"【仅多目标任务】声明本任务要各自达成最终结果的目标集合(系统会自动按根域名归并:同一根域的子域算一个目标)。"+
			"用于「建任务时没给具体目标」的场景(例如只给搜索引擎 key、要自己搜资产):侦察确定主目标后调用,系统会为每个目标建立独立 goal 并登记测试范围,全部达成(或关闭不可达)才收官。也可用于补充/修正目标集。"+
			"**只声明归属置信度 ≥0.70 的目标**：侦察可以广泛收集候选，但低置信候选只登记为资产/线索，不纳入测试范围。",
		obj(map[string]any{
			"targets":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "目标清单(域名 / IP)。同一根域的子域会自动归并为一个目标"},
			"confidence": map[string]any{"type": "number", "description": "本批目标的归属置信度 0~1，必须 ≥0.70；依据应来自根域关系/网段/CNAME/品牌/搜索证据等。未提供按最低阈值 0.70 处理。"},
			"reason":     str("归属依据（搜索来源、whois/证书/CNAME/品牌证据等，可审计）"),
		}, "targets"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			if !t.multiTarget {
				return toolErrorf("当前任务不是多目标模式,无需 set_targets"), nil
			}
			if t.declareTargets == nil {
				return toolErrorf("set_targets 未启用"), nil
			}
			var a struct {
				Targets    []string `json:"targets"`
				Confidence float64  `json:"confidence"`
				Reason     string   `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			if len(a.Targets) == 0 {
				return toolErrorf("targets 不能为空"), nil
			}
			if a.Confidence <= 0 {
				a.Confidence = 0.70 // 最低纳入阈值；模型未显式给出时不放行任何更低置信度的声明
			}
			if a.Confidence > 1 {
				return toolErrorf("confidence 必须在 0~1 之间"), nil
			}
			if a.Confidence < 0.70 {
				return toolErrorf(fmt.Sprintf("归属置信度 %.2f < 0.70：先补充归属证据（根域/网段/CNAME/品牌/搜索来源）再声明目标；低置信候选只应登记为资产/线索", a.Confidence)), nil
			}
			n, err := t.declareTargets(a.Targets, a.Confidence, a.Reason)
			if err != nil {
				return toolErrorf("set_targets 失败: " + err.Error()), nil
			}
			return toolText(fmt.Sprintf("目标集已确定并登记测试范围,补充建立 %d 条目标 goal", n)), nil
		})
}

// closeTargetTool 把一个多目标任务里确证不可达的目标关闭,避免任务卡到超时。
func (t *ToolSet) closeTargetTool() einotool.BaseTool {
	return t.writeExpTool("close_target",
		"【仅多目标任务】把某个目标标记为【不可达并关闭】——只在经充分尝试确证无法达成(无漏洞 / 目标下线 / 被永久阻断)时使用,避免任务永远达不到「全部目标达成」而卡到超时。必须写清 reason(已尝试的打法与证据)。关闭后该目标不再计入收官条件。\n"+
			"**confidence(必填,收口分级)**:observed=穷尽确认不可达(该面端点已全列、所有已知手法都试过)——可关闭;inferred=预算/熔断/单点受阻(可能只是 IP 封禁/预算耗尽,换出口/换方法可能可破)——**应传 inferred 并把它当「暂停」而非真正废弃**。系统会给 abandoned 挂留痕 fact 供审计。",
		obj(map[string]any{
			"goal_id":    idp("要关闭的目标节点 id"),
			"reason":     str("为什么判定该目标不可达(已尝试的打法 + 证据;必填)"),
			"confidence": str("observed(穷尽确认不可达) / inferred(预算/熔断/单点受阻,暂停而非废弃)"),
		}, "goal_id", "reason", "confidence"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			if !t.multiTarget {
				return toolErrorf("close_target 仅用于多目标任务"), nil
			}
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				Reason     string          `json:"reason"`
				Confidence string          `json:"confidence"`
			}
			_ = json.Unmarshal(in, &a)
			goal := pid(a.GoalID)
			if goal == 0 || strings.TrimSpace(a.Reason) == "" {
				return toolErrorf("goal_id 与 reason 必填"), nil
			}
			conf := strings.ToLower(strings.TrimSpace(a.Confidence))
			if conf != "observed" && conf != "inferred" {
				conf = "observed"
			}
			n, err := t.ts.GetNode(goal)
			if err != nil || n == nil || n.Kind != db.KindGoal {
				return toolErrorf("goal_id 必须是本任务的目标节点"), nil
			}
			factID, err := t.ts.MarkGoalAbandonedWithReason(goal, a.Reason, t.worker, conf)
			if err != nil {
				return toolErrorf("关闭目标失败: " + err.Error()), nil
			}
			// inferred = 暂停,不是收敛:预算/熔断/单点受阻时换出口/换方法可能可破,
			// 不应因一次受阻就把目标废弃掉。observed(穷尽确认)才进入收敛判定。
			if conf == "inferred" {
				return toolText(fmt.Sprintf("目标 #%d 已标记 inferred（暂停，非废弃）：预算/熔断/单点受阻，换出口或换方法后应重试而非放弃（留痕 fact #%d）", goal, factID)), nil
			}
			// 收敛闸门:abandoned 是"该目标停止推进",不单独触发任务完成;且即便所有
			// 目标都 closed,覆盖度不达标也不允许收尾(半途而终闸门)。
			if block := t.convergenceBlocked(); block != "" {
				return toolText(fmt.Sprintf("目标 #%d 已标记不可达（留痕 fact #%d）；但收敛闸门拦下任务收尾：%s", goal, factID, block)), nil
			}
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				open := 0
				for _, g := range goals {
					if g.State != "met" && g.State != "abandoned" {
						open++
					}
				}
				metOnly := true
				for _, g := range goals {
					if g.State != "met" {
						metOnly = false
						break
					}
				}
				if open == 0 && metOnly {
					t.GoalMet = true
					t.Reason = "所有目标均已达成"
					return toolText("目标已关闭；全部目标已达成，任务完成"), nil
				}
			}
			return toolText(fmt.Sprintf("目标已关闭（留痕 fact #%d）", factID)), nil
		})
}

func (t *ToolSet) proveGoal() einotool.BaseTool {
	return t.writeExpTool("prove_goal", "当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，并标记目标 met。",
		obj(map[string]any{
			"goal_id":     idp("目标节点 id"),
			"evidence_id": idp("证明它的发现/事实节点 id"),
			"reason":      str("为什么这个证据满足该目标"),
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return toolErrorf("goal_id 和 evidence_id 必填"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return toolErrorf("goal_id 必须是本任务的目标节点（关联任务目标只读）"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return toolErrorf("evidence_id 必须是本任务或直接关联任务的事实/漏洞节点"), nil
			}
			// 事实证据的可信度门槛：inferred(待复核)的阴性/推断结论不能直接证明目标，
			// 否则"端口关闭/不可注入"这类未复核观察会被当成交付成果。先用成熟工具复核，
			// 再 confirm_fact 升级为 confirmed。
			if evidenceNode.Kind == db.KindFact && factConfidenceOf(evidenceNode) == FactConfidenceInferred {
				return toolErrorf(fmt.Sprintf("证据事实 %d 仍是 inferred(待复核)，不能作为目标达成证据；先用成熟工具复核该结论并 confirm_fact 升级为 confirmed 后再 prove_goal", ev)), nil
			}
			// 多目标模式:只接受逐目标 goal(带 payload.target)。聚合目标(无 target)不能用来
			// 收官——目标集未定时应先 set_targets,否则单点成功会提前完成任务。
			if t.multiTarget && goalTargetOf(goalNode) == "" {
				return toolErrorf("多目标模式：该目标未归属任何目标。请先确定目标集（侦察后调 set_targets），再针对每个目标分别 prove_goal；不要用聚合目标收官"), nil
			}
			// 多目标强校验:goal 若归属某个目标(payload.target),证据必须锚定到该目标,
			// 防止拿 A 域的证据去证明 B 域的目标(payload 由 goals 拆解器逐目标写入)。
			if target := goalTargetOf(goalNode); target != "" && !t.evidenceMatchesTarget(evidenceNode, target) {
				return toolErrorf(fmt.Sprintf("目标 %d 要求证据锚定到目标 %q：该证据未关联该目标的资产/内容，不能作为它的达成证据；请提供针对该目标的 finding/fact（或先在报告里锚定该目标资产）", goal, target)), nil
			}
			if err := t.verifyGoal(goalNode, evidenceNode); err != nil {
				return toolErrorf("prove_goal rejected by verifier: " + err.Error()), nil
			}
			if err := t.ts.ProveGoal(goalNode, evidenceNode, a.Reason); err != nil {
				return toolErrorf(err.Error()), nil
			}
			// 每标记一个目标 met，就检查本任务是否【所有目标】都已 met；若是，自动判定
			// 任务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if met, err := t.allGoalsVerified(); err == nil && met {
				goals, _ := t.ts.ListByKind(db.KindGoal, 1000)
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					// 覆盖度闸门:即便全部 met,范围内资产覆盖不达标也不收尾。
					if block := t.convergenceBlocked(); block != "" {
						return toolText(fmt.Sprintf("goal %d marked met；但收敛闸门拦下任务收尾：%s", goal, block)), nil
					}
					t.GoalMet = true
					t.Reason = fmt.Sprintf("所有 %d 个目标均已 met（最后由 goal %d 触发）", len(goals), goal)
					if t.worker == "planner" {
						// Eino v0.9.24: all goals are verified, so end this Planner round
						// right after the current tool batch instead of spending another
						// full-context LLM turn just to emit a closing message.
						_ = adk.SetToolReturnDirectly(ctx)
					}
					return toolText(fmt.Sprintf("goal %d marked met；本任务所有目标均已达成，任务自动判定完成", goal)), nil
				}
			}
			return toolText(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() einotool.BaseTool {
	return writeTool("goal_met", "【立即结束整个任务】仅在全部目标均已通过 prove_goal 证据核验后可调用。它不能绕过逐个证明，也不是用来结束本轮规划；没有新意图或等待 worker 时直接结束本轮即可。",
		obj(map[string]any{"reason": str("达成理由（必须是目标真正达成的证据，不能是“本轮无新方向”这类结束本轮的理由）")}, "reason"),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			if t.ts == nil {
				return toolErrorf("goal_met requires task context"), nil
			}
			met, err := t.allGoalsVerified()
			if err != nil || !met {
				return toolErrorf("goal_met rejected: prove every goal with evidence first"), nil
			}
			// 代码级兜底：goal_met 是绕过逐个 prove_goal 的全局收官，不能凭一句话把
			// 未达成目标盖章。只要还有未 met 的目标就拒绝，逼模型先 prove_goal。
			goals, _ := t.ts.ListByKind(db.KindGoal, 1000)
			var unmet []string
			for _, g := range goals {
				if g.State == "met" {
					continue
				}
				// 收敛语义:abandoned 只是"停止推进",不等于目标达成;整体收官只以
				// 全部 met 为准。
				var p struct {
					Text string `json:"text"`
				}
				_ = json.Unmarshal(g.Payload, &p)
				label := strings.TrimSpace(p.Text)
				if label == "" {
					label = g.State
				}
				unmet = append(unmet, fmt.Sprintf("#%d %s(%s)", g.ID, label, g.State))
				if len(unmet) >= 5 {
					break
				}
			}
			if len(unmet) > 0 {
				return toolErrorf(fmt.Sprintf("仍有未达成目标：%s；请先用 prove_goal 逐个证明，全部 met 后才能整体收官（abandoned 只是停止推进，不是达成）", strings.Join(unmet, "；"))), nil
			}
			// 覆盖度闸门:全部 met 但范围内资产覆盖不达标,也不允许收官。
			if block := t.convergenceBlocked(); block != "" {
				return toolErrorf("全部目标已达成，但收敛闸门拦下收官：" + block), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			if t.worker == "planner" {
				_ = adk.SetToolReturnDirectly(ctx)
			}
			return toolText("acknowledged: all goals met, task completed"), nil
		})
}

// --- convergence (多目标收敛闸门) ---

// convergenceCoverageMin 是收敛前的覆盖度门槛(百分比)。「所有目标已达成」后,若任务
// 范围内资产覆盖度仍低于该阈值,说明大量范围内资产未测——此时即使 goals 全部
// met/abandoned 也不允许收尾(半途而终闸门)。
// 仅当资产覆盖度功能开启、范围已锚定、分母>0 时该闸门才生效;未启用/未锚定不阻塞
// (保持既有行为,避免误伤无覆盖度语义的任务)。
const convergenceCoverageMin = 90

// convergenceBlocked 检查收敛闸门:返回非空字符串表示「不允许收敛」的原因,空串=可收敛。
// 目前只有覆盖度门槛;将来可加「无高危未测资产」等判据。
// 覆盖度功能关闭 / 范围未锚定(分母=0) / as 缺失 → 返回空串(不阻塞,维持既有行为)。
func (t *ToolSet) convergenceBlocked() string {
	if t == nil || t.as == nil || t.ts == nil || t.taskID <= 0 {
		return ""
	}
	cov, err := t.as.TaskCoverageWithSources(t.taskID)
	if err != nil {
		return ""
	}
	if cov == nil || cov.Denominator <= 0 {
		return "" // 范围未锚定,无覆盖度语义
	}
	if cov.Pct != nil && *cov.Pct >= convergenceCoverageMin {
		return ""
	}
	// 覆盖度未达门槛:检查是否还有未测资产(分母>0 但测试很少)。
	pct := 0.0
	if cov.Pct != nil {
		pct = *cov.Pct
	}
	return fmt.Sprintf("范围内资产覆盖度 %.0f%%（%d/%d）低于收敛门槛 %d%%：还有大量范围内资产未测，不允许仅凭目标终态收尾。请继续派意图覆盖未测资产，或先确认它们确实不需测（如已确认与已测资产同指纹/同族、或属误入范围的线索）。", pct, cov.Tested, cov.Denominator, convergenceCoverageMin)
}

// goalTargetOf 读取 goal payload 里的 target(多目标模式由 goals 拆解器写入)。
func goalTargetOf(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Target string `json:"target"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return strings.TrimSpace(p.Target)
}

// evidenceMatchesTarget 判断证据是否锚定到目标:优先按证据关联的资产判定(域名/根域名/IP
// 相等,或资产域名是目标的子域);证据无资产信息时退回文本包含目标(大小写不敏感)。
func (t *ToolSet) evidenceMatchesTarget(ev *db.Node, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" || ev == nil {
		return true
	}
	ids := t.evidenceAssetIDs(ev)
	if len(ids) > 0 && t.as != nil {
		if assets, err := t.as.GetByIDs(ids); err == nil {
			for _, a := range assets {
				if assetMatchesTarget(a, target) {
					return true
				}
			}
		}
	}
	return strings.Contains(strings.ToLower(string(ev.Payload)), target)
}

// evidenceAssetIDs 取证据关联的资产 id:漏洞节点查 findings.asset_ids;事实节点读 payload。
func (t *ToolSet) evidenceAssetIDs(ev *db.Node) []int64 {
	if ev.Kind == db.KindFinding && t.as != nil {
		if ids, err := t.as.FindingAssetIDsByNodeID(ev.ID); err == nil {
			return ids
		}
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	_ = json.Unmarshal(ev.Payload, &p)
	return p.AssetIDs
}

func assetMatchesTarget(a *db.Asset, target string) bool {
	if a == nil {
		return false
	}
	if strings.EqualFold(a.Domain, target) || strings.EqualFold(a.RootDomain, target) || strings.EqualFold(a.IP, target) {
		return true
	}
	if d := strings.ToLower(a.Domain); d != "" && strings.HasSuffix(d, "."+target) {
		return true
	}
	for _, b := range a.BoundDomains {
		bl := strings.ToLower(strings.TrimSpace(b))
		if bl == target || strings.HasSuffix(bl, "."+target) {
			return true
		}
	}
	return false
}

// --- worker write tools ---

func (t *ToolSet) addFinding() einotool.BaseTool {
	return writeTool("report_finding", "记录确认的漏洞，用 evidence 提供命令输出、日志等可验证证据。任务上下文传当前 intent_id。返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。", obj(map[string]any{
		"vulnclass": str("漏洞类别"), "name": str("漏洞名称"), "severity": str("critical|high|medium|low"), "summary": str("发现摘要"),
		"intent_id": idp("当前任务的意图 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 id"},
		"evidence":         str("证据/PoC 文本"),
		"evidence_hint_id": idp("可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；不能引用继承提示或其他漏洞的提示"),
		"traffic_refs": map[string]any{"type": "array", "description": "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / verification 补充验证 / supporting 辅助证据。",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 返回的真实流量 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("该流量如何支持漏洞结论")}, "traffic_id")},
	}, "vulnclass", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (string, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return toolErrorf(err.Error()), nil
		}
		if t.ts == nil {
			return toolErrorf("report_finding 需要任务上下文；平台对话请通过 add_task_hint 向对应任务交接漏洞，并在提示中携带已有的 traffic_refs，由任务 Agent 登记。已登记漏洞可用 bind_finding_traffic 补绑。"), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "已关闭，可在页面人工关联" note, which is what the caller needs.
		if !findingTrafficBindingEnabled(ctx) {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return toolErrorf("evidence_hint_id 必须为有效的提示节点 ID；无交接提示时省略"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return toolErrorf(err.Error()), nil
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs)}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return toolErrorf("流量证据存储不可用；未登记漏洞"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return toolErrorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound"}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
			if !findingTrafficBindingEnabled(ctx) {
				result.EvidenceNote = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"
			}
		}
		raw, _ := json.Marshal(result)
		return toolText(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`   // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	Confidence string            `json:"confidence"` // observed（直接看到）| inferred（据现象推断）| confirmed（经复核坐实）
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
	// ChainDead 标记「某条攻击链对该目标【类别】已穷尽且走不通」，供规划者跨目标收敛
	// （同一死链在家族每台机反复空转）。true 时本事实作为「全局/同族封死」信号，
	// planner 生成新意图时过滤命中同链/同族的方向。
	ChainDead  bool   `json:"chain_dead"`
	ChainScope string `json:"chain_scope"` // global=所有同族目标都跳过(默认) | family=仅同技术栈/同类资产跳过
	ChainDesc  string `json:"chain_desc"`  // 对该链的描述（如 "Laravel+绑本地DB 收割站"），供 planner 识别
}

// NormalizeChainScope 把 chain_scope 规范到两档；空/未知 → global（默认封死面最广，
// 规划者宁可多跳过一条已证实的死链，也不愿家族内每台机再空转一遍）。
func NormalizeChainScope(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "family") {
		return "family"
	}
	return "global"
}

// fact 可信度三档：自研工具的阴性结论"445 被封死"曾被当成铁案事实，planner 在错误
// 事实上空转数轮。inferred 与 confirmed 必须和直接观察区分开。
const (
	FactConfidenceObserved  = "observed"  // 输出里直接看到的证据（默认）
	FactConfidenceInferred  = "inferred"  // 推断/间接证据/自研工具阴性结论
	FactConfidenceConfirmed = "confirmed" // 经复核/成熟工具验证坐实
)

// normalizeFactConfidence 把模型自报的 confidence 规范到三档：空/未识别 → observed（默认档）。
func normalizeFactConfidence(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case FactConfidenceInferred:
		return FactConfidenceInferred
	case FactConfidenceConfirmed:
		return FactConfidenceConfirmed
	default:
		return FactConfidenceObserved
	}
}

// negativeConclusionPatterns 阴性结论的保守关键词检测（中英文）。宁误伤（多标 inferred）
// 勿漏判：命中即强制 observed→inferred，需成熟工具复核后才能经 confirm_fact 升 confirmed。
var negativeConclusionPatterns = []string{
	"不可用", "被封", "无响应", "不存在", "不支持",
	"not supported", "blocked", "unreachable", "no response", "filtered",
}

// isNegativeConclusion 判断文本（summary+detail）是否是"X 不可用/被封/不存在"类阴性结论。
func isNegativeConclusion(text string) bool {
	s := strings.ToLower(text)
	for _, p := range negativeConclusionPatterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// factDowngradeNote 阴性结论被自动降级时在工具返回里告知模型的话术。
const factDowngradeNote = "阴性结论已标 inferred（不可直接当铁案事实）；用成熟工具/直接证据复核后可调 confirm_fact 升级为 confirmed。"

// factConfidenceOf reads a fact node's payload confidence ("observed"/"inferred"/
// "confirmed"). Legacy nodes without the field return "" (treated as observed by
// callers that only need to reject the explicit inferred state).
func factConfidenceOf(n *db.Node) string {
	if n == nil || len(n.Payload) == 0 {
		return ""
	}
	var p struct {
		Confidence string `json:"confidence"`
	}
	if json.Unmarshal(n.Payload, &p) != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(p.Confidence))
}

// recordOneFact 写一条 fact 节点并连到意图（intent→yields→fact）。defaultIntent 为
// 批量时的默认意图（本条未给 intent_id 时用）。note 非空时是要随工具返回告知模型的
// 提示（目前只有阴性结论被自动降级 inferred 这一种）。
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, string, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, "", fmt.Errorf("summary 不能为空")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	// confidence 永远落库（默认 observed）——阴性结论强制降级 inferred：自研工具
	// 的"被封/不可注入"类结论必须经成熟工具复核 + confirm_fact 才能当铁案。
	conf := normalizeFactConfidence(it.Confidence)
	var note string
	if conf == FactConfidenceObserved && isNegativeConclusion(it.Summary+"\n"+it.Detail) {
		conf = FactConfidenceInferred
		note = factDowngradeNote
	}
	payload["confidence"] = conf
	// 失败模式全局收敛：chain_dead 标记写进 payload，规划者据此过滤同链/同族方向。
	// global=所有同族目标都跳过；family=仅同技术栈/同类资产。
	if it.ChainDead {
		payload["chain_dead"] = true
		payload["chain_scope"] = NormalizeChainScope(it.ChainScope)
		if d := strings.TrimSpace(it.ChainDesc); d != "" {
			payload["chain_desc"] = d
		}
		// 封死结论必须被规划者采信，confidence 不得是 inferred——只有「手段已穷尽且
		// 直接看到」才能封死一条链；证据弱就不该封（宁可不封，避免误杀有效方向）。
		if conf == FactConfidenceInferred {
			conf = FactConfidenceObserved
			payload["confidence"] = conf
		}
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, "", fmt.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
		// 继承意图的目标归属:多目标任务里 facts 必须能按目标归类,否则规划者只能
		// 通过意图血缘间接推断,跨目标时极易误用。
		if tg := intentTargetOf(node.Payload); tg != "" {
			payload["target"] = tg
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, "", err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, note, nil
}

func (t *ToolSet) recordFact() einotool.BaseTool {
	return t.writeExpTool("record_fact", "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——包括指纹/枚举等【正向结论】，和'端口关闭'/'参数不可注入'/'未发现登录入口'等【否定结论】。\n"+
		"⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条，可以合并成一条事实的就尽量用一条事实表示：summary=对本次结论的总结性一句话，detail=相关细节（可含多个具体项）。例：指纹意图→一条事实 {summary:'识别了 X 站点的技术栈与响应特征', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}，而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n"+
		"★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n"+
		"⚠️只写你在工具输出里【真实看到】的结论，不要脑补。evidence 与 confidence 用来防止不准确的结论污染图谱：\n"+
		"  · evidence=支撑本结论的【一行】关键证据（命令+最能证明的那一两行输出），**务必简洁**——细节已在 detail，这里不要再粘大段输出。\n"+
		"  · confidence=observed（输出里直接看到）| inferred（据现象推断/间接证据/自研工具的阴性结论）| confirmed（经复核/成熟工具坐实——一般由 confirm_fact 升级而来，不要直接自标）。\n"+
		"  · **否定类结论**（不可注入/端口关闭/未发现入口等）只写\"观察 + 试探性读法\"——陈述你实际看到什么，方向是否放弃由规划者综合全局定；务必给 evidence，手段没穷尽或证据弱（含只探一次、看起来像）标 inferred，确已穷尽且直接看到才标 observed。\n"+
		"  · 系统规则：文本含\"不可用/被封/无响应/不存在/不支持/blocked/unreachable\"等阴性结论特征时，observed 会被【自动降为 inferred】并在返回里提示；之后你用成熟工具/直接证据复核坐实了，再调 confirm_fact 升级为 confirmed。"+
		"★**失败模式全局收敛（chain_dead）**：当你在某目标上验证某条攻击链已**穷尽且走不通**（如\"Laravel 应用 docroot 泄露但无 DB 密码 / MySQL 绑 127.0.0.1 / 目标表不存在\"），且这属于【对某一类目标的常见死法】时，把本事实标 chain_dead=true——它会让规划者后续对【同族目标】自动跳过这条链，避免一台台重复空转。chain_scope：global（默认，所有同族目标都跳过）/ family（仅同技术栈/同类资产跳过）。 chain_desc 用一句话描述该链适用面（如\"Laravel+绑本地DB 收割站\"）。**只有手段已穷尽、直接看到才可标 chain_dead**（证据弱时系统会强制升为 observed 仍不算封死）；单个目标偶发受阻不是死链，不要乱标。",
		obj(map[string]any{
			"facts":       map[string]any{"type": "array", "description": "【有多条不同结论时用】事实数组，元素字段同下方顶层字段（summary/detail/evidence/confidence/intent_id/asset_ids）；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":     str("对本次探索结论的【总结性一句话】（是对 detail 的概括）"),
			"intent_id":   idp("产生本事实的意图 id（你领到的意图；批量时作为各条默认）"),
			"detail":      str("本事实的相关细节：把这次探索的多个观察事实都写进这里"),
			"evidence":    str("【一行】关键证据：命令 + 最能证明结论的那一两行输出。务必简洁，不要粘大段输出（细节放 detail）。"),
			"confidence":  str("observed（输出里直接看到）| inferred（据现象推断/间接证据/自研工具阴性结论）| confirmed（一般由 confirm_fact 复核升级，勿直接自标）。否定结论务必如实标注。"),
			"asset_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id（可选，0/1/多个）：该事实涉及哪些资产"},
			"chain_dead":  map[string]any{"type": "boolean", "description": "（可选）标记该攻击链对某类目标已穷尽走不通，供规划者跨目标收敛跳过同链；默认 false。只有手段已穷尽、直接看到才可标 true。"},
			"chain_scope": str("（可选，配合 chain_dead）global=所有同族目标都跳过(默认) | family=仅同技术栈/同类资产跳过"),
			"chain_desc":  str("（可选，配合 chain_dead）一句话描述该链适用面，如 \"Laravel+绑本地DB 收割站\""),
		}),
		func(_ context.Context, in json.RawMessage) (string, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认

			ids := make([]int64, len(items))
			errs := map[string]string{}
			notes := map[string]string{}
			for i, it := range items {
				id, note, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				if note != "" {
					notes[strconv.Itoa(i)] = note
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return toolErrorf(e), nil
				}
				msg := fmt.Sprintf("fact recorded: %d", ids[0])
				if n := notes["0"]; n != "" {
					msg += "\n⚠️" + n
				}
				return toolText(msg), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			if len(notes) > 0 {
				out["notes"] = notes
			}
			return jsonResult(out)
		})
}

// confirmFact 把一条 inferred 事实升级为 confirmed（阴性结论被自动降级后的配套出口：
// worker/planner 用成熟工具/直接证据复核坐实，再经本工具盖章）。带审计
// （confirmed_by/confirmed_at 落进 payload），fact 必须属于本任务。
func (t *ToolSet) confirmFact() einotool.BaseTool {
	return writeTool("confirm_fact",
		"把一条 inferred 事实升级为 confirmed。【只有当你已用成熟工具/直接证据复核过该结论】才能调用——例如 record_fact 的阴性结论被系统自动降级后，你用 nmap/nc 等成熟工具复测坐实，再调本工具。必须同时给出复核证据（工具/命令 + 关键输出）。",
		obj(map[string]any{
			"fact_id":  idp("要升级为 confirmed 的事实节点 id（必须属于本任务）"),
			"evidence": str("复核证据（必填，一行）：本次复核用的工具/命令 + 最能证明结论的关键输出。不能用原结论复述代替。"),
		}, "fact_id", "evidence"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			if t.ts == nil {
				return toolErrorf("confirm_fact 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				FactID   json.RawMessage `json:"fact_id"`
				Evidence string          `json:"evidence"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.FactID)
			if id <= 0 {
				return toolErrorf("fact_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindFact {
				return toolErrorf("fact_id 必须是本任务的事实节点（关联任务节点只读）"), nil
			}
			var p map[string]any
			_ = json.Unmarshal(node.Payload, &p)
			if prev, _ := p["confidence"].(string); prev == FactConfidenceConfirmed {
				return toolText(fmt.Sprintf("fact %d 已是 confirmed，无需重复确认", id)), nil
			}
			if strings.TrimSpace(a.Evidence) == "" {
				return toolErrorf("evidence 必填：请给出本次复核的工具/命令与关键输出；只复述原结论不算复核"), nil
			}
			if err := t.ts.ConfirmFactWithEvidence(id, t.worker, strings.TrimSpace(a.Evidence)); err != nil {
				return toolErrorf(err.Error()), nil
			}
			if t.notify != nil {
				t.notify() // 唤醒 planner：一条 inferred 事实被坐实，可能影响规划方向
			}
			return toolText(fmt.Sprintf("fact %d 已升级为 confirmed", id)), nil
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id。
func (t *ToolSet) addOneHint(ctx context.Context, it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled(ctx) {
		return 0, fmt.Errorf("Agent 自动绑定流量已关闭，未保存携带 traffic_refs 的提示；可在系统设置开启，或仅交接文字")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text           string   `json:"text"`
	VulnClass      string   `json:"vulnclass"`
	CoverageMinPct *float64 `json:"coverage_min_pct,omitempty"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	payload := map[string]any{"text": text}
	if it.CoverageMinPct != nil {
		if *it.CoverageMinPct < 0 || *it.CoverageMinPct > 100 {
			return 0, fmt.Errorf("coverage_min_pct must be between 0 and 100")
		}
		payload["coverage_min_pct"] = *it.CoverageMinPct
	}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() einotool.BaseTool {
	return writeTool("set_goals",
		"给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"+
			"★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"+
			"vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。",
		obj(map[string]any{
			"goals":            map[string]any{"type": "array", "description": "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,一个独立可验证的最终目标)+ vulnclass(可选)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":             str("[单条] 一个独立可验证的最终目标"),
			"coverage_min_pct": map[string]any{"type": "number", "minimum": 0, "maximum": 100, "description": "可选：仅当用户明确要求资产覆盖百分比时填写 0–100；批量 goals 的每项也支持此字段。"},
			"vulnclass":        str("[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空"),
		}),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			if t.ts == nil {
				return toolErrorf("set_goals 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if t.worker == "goals" && len(addedTexts) > 0 && len(errs) == 0 {
				// One-shot goal decomposer finishes immediately once all goals are
				// persisted (other parallel calls in the same batch such as
				// set_constraints / add_task_scope still complete normally).
				// Interactive agents (mainagent) keep normal follow-up replies.
				_ = adk.SetToolReturnDirectly(ctx)
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return toolErrorf(e), nil
				}
				return toolText(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type 必须是 allow 或 deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() einotool.BaseTool {
	return writeTool("set_constraints",
		"给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"+
			"约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"+
			"★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"+
			"只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":        str("[单条] 一条操作约束的内容"),
			"type":        str("[单条] allow(允许)或 deny(禁止);缺省按 deny 处理"),
		}),
		func(_ context.Context, in json.RawMessage) (string, error) {
			if t.ts == nil {
				return toolErrorf("set_constraints 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return toolErrorf(e), nil
				}
				return toolText(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() einotool.BaseTool {
	return t.writeExpTool("add_hint", "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方顶层字段（text/asset_ids/traffic_refs）。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{"text": str("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[单条] 提示内容，如'重点挖认证后接口'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个）"},
		}),
		func(ctx context.Context, in json.RawMessage) (string, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(ctx, it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return toolErrorf(e), nil
				}
				return toolText(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() einotool.BaseTool {
	return t.writeExpTool("kill_work", "终止一条正在运行的意图(work)。用于叫停跑偏/无意义的探索；被终止的意图标记为 stopped，不再自动重领。先用 get_worker_output 看看它在干嘛再决定。",
		obj(map[string]any{"intent_id": idp("要终止的意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			if t.killWork == nil {
				return toolErrorf("kill_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return toolErrorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return toolErrorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if err := t.killWork(id); err != nil {
				return toolErrorf(err.Error()), nil
			}
			return toolText(fmt.Sprintf("已向意图 %d 的 work 发送终止信号", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("停做 X、聚焦 Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() einotool.BaseTool {
	return t.writeExpTool("steer_work", "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展：worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 get_worker_output 看它在干嘛。",
		obj(map[string]any{
			"intent_id": idp("要纠偏的意图 id（= work 句柄）"),
			"message":   str("给 worker 的纠偏指令，明确让它停止什么、转向什么"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			if t.steerWork == nil {
				return toolErrorf("steer_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return toolErrorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return toolErrorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return toolErrorf("message 必填"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return toolErrorf(err.Error()), nil
			}
			return toolText(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效）", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至中止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() einotool.BaseTool {
	return t.readExpTool("get_worker_output", "取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 source_task_id/inherited=true 且只读。正常结束返回其总结；被终止(stopped)/异常的 work 返回其截至中止时的最后输出。",
		obj(map[string]any{"intent_id": idp("意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return toolErrorf("intent_id 必填"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return toolErrorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return toolErrorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return toolErrorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "（该 work 尚无任何输出）",
					}, intentNode.SourceTaskID))
				}
				return toolText("（该 work 尚无任何输出）"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() einotool.BaseTool {
	return t.readExpTool("get_worker_trace",
		"查看某条意图(work)的【执行过程】（区别于 get_worker_output 只给最终结论）。三种用法：\n"+
			"① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤100字，含 step_id；只是动作轮廓，不含完整输出）；\n"+
			"② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n"+
			"③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 5 个，超出只返回前 5 个并在 notice/omitted_step_ids 里告知未取的。\n"+
			"典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
			"q":         str("关键字：只返回摘要/完整输出命中它的步骤（可选；与 step_ids 互斥）"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要取完整内容的 step_id（来自①/②返回；一次最多取 5 个，多传只返回前 5 个，其余在 omitted_step_ids 里列出）"},
			"limit":     intp("摘要流/检索的返回上限（可选）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return toolErrorf("intent_id 必填"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return toolErrorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return toolErrorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return toolErrorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return toolErrorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() einotool.BaseTool {
	return t.readExpTool("search_all_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。"+
			"已自动排除你自己这条意图的步骤（那些本就在你上下文里）。"+
			"只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。",
		obj(map[string]any{
			"q":     str("关键字（在所有 work 步骤的摘要+完整输出里搜）"),
			"limit": intp("返回上限，默认 100（可选）"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (string, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return toolErrorf("q 必填"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return toolErrorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() einotool.BaseTool {
	return t.readExpTool("list_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。"+
			"你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。"+
			"只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。",
		obj(map[string]any{
			"q":     str("按 summary 关键字过滤（可选）"),
			"limit": intp("返回上限，默认 50（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (string, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return toolErrorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
// coverageNoteFieldDoc 是 graph_overview coverage 字段说明的 planner 代码固定尾
// (INNA tools.go 同名常量):告诉规划者 coverage 是下限参考、怎么增补范围,防止
// 把 coverage.pct 当唯一达成判据、或据偏低数值误判"已测完/没测完"。
const coverageNoteFieldDoc = "\n\n**coverage 字段说明**：coverage 是资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，**它是下限参考，不能单独作为达成/未达成的唯一依据**，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产【通常不调用 list_untested_assets，按照任务推进即可】。coverage.scope 是本任务授权边界；自动纳入只收归属置信度 ≥70% 的资产，低置信资产只登记为线索。"

func (t *ToolSet) PlannerTools() []einotool.BaseTool {
	return []einotool.BaseTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1/§6.2: restore folded cold nodes (digest body → members → detail)
		// and drill a single asset's digests (cold_index directory).
		t.expandDigest(), t.expandIndex(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.setTargetsTool(), t.closeTargetTool(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// confirm_fact：复核坐实后把 inferred 事实（系统自动降级的阴性结论）升级为 confirmed。
		t.confirmFact(),
		// report_finding：规划态势研判时若自身已确证漏洞，可直接登记（与 worker 同工具）。
		t.addFinding(),
		// list_companies：查看企业列表 + scope + 资产数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把域名/IP/CIDR/ICP/关键词纳入某公司的资产范围（自动认领命中资产）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本任务测试范围(覆盖度分母)。
		t.addTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
	}
}
