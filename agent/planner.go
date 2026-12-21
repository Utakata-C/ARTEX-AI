package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/jaykwok/artex/agent/chainskel"
	"github.com/jaykwok/artex/db"
	"github.com/jaykwok/artex/intercept"
	"github.com/jaykwok/artex/internal/einoruntime/runner"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder FindingRecorder
	prov            model.ToolCallingChatModel
	window          int
	windowFn        func() int
	maxTurns        int
	killWork        func(intentID int64) error
	steerWork       func(intentID int64, msg string) error
	// multiTargetFn reports whether the task is multi-target (one goal per target).
	// declareTargets backs the set_targets tool (declared after reconnaissance).
	multiTargetFn func(taskID int64) bool
	// targetsFn returns the task's authoritative multi-target list (root-grouped).
	// Read per Plan so set_targets declarations show up immediately.
	targetsFn         func(taskID int64) []string
	declareTargets    func(taskID int64, raw []string, confidence float64, reason string) (int, error)
	proxyAddr         string
	proxyCACert       string
	webSearch         WebSearchOpts
	workDir           string
	injectConstraints func() bool
	nonStreamingFn    func() bool
	maxTokensFn       func() int
	supportsVisionFn  func() bool
	compactor         *Compactor
	hooks             *RuntimeHooks
}

func NewPlanner(prov model.ToolCallingChatModel, workDir string, window, maxTurns int) *Planner {
	return &Planner{prov: prov, workDir: workDir, window: window, maxTurns: maxTurns}
}

func (p *Planner) SetHooks(h *RuntimeHooks)                               { p.hooks = h }
func (p *Planner) SetCompactionWindowResolver(fn func() int)              { p.windowFn = fn }
func (p *Planner) SetCompactor(c *Compactor)                              { p.compactor = c }
func (p *Planner) SetNonStreaming(fn func() bool)                         { p.nonStreamingFn = fn }
func (p *Planner) nonStreaming() bool                                     { return p.nonStreamingFn != nil && p.nonStreamingFn() }
func (p *Planner) SetMaxTokens(fn func() int)                             { p.maxTokensFn = fn }
func (p *Planner) SetSupportsVision(fn func() bool)                       { p.supportsVisionFn = fn }
func (p *Planner) supportsVision() bool                                   { return p.supportsVisionFn == nil || p.supportsVisionFn() }
func (p *Planner) SetProxy(addr, caCert string)                           { p.proxyAddr, p.proxyCACert = addr, caCert }
func (p *Planner) SetWebSearch(o WebSearchOpts)                           { p.webSearch = o }
func (p *Planner) SetConstraintInject(fn func() bool)                     { p.injectConstraints = fn }
func (p *Planner) wantConstraints() bool                                  { return p.injectConstraints == nil || p.injectConstraints() }
func (p *Planner) SetKillWork(fn func(intentID int64) error)              { p.killWork = fn }
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// SetMultiTargetResolver wires the per-task multi-target flag (one goal per target;
// single-target success must not complete the task).
func (p *Planner) SetMultiTargetResolver(fn func(taskID int64) bool) { p.multiTargetFn = fn }

// SetTaskTargetsResolver wires the per-task target list (multi-target mode). Used
// for per-target intent attribution and the multi_target overview block.
func (p *Planner) SetTaskTargetsResolver(fn func(taskID int64) []string) { p.targetsFn = fn }

func (p *Planner) targetsForTask(taskID int64) []string {
	if p.targetsFn == nil {
		return nil
	}
	return p.targetsFn(taskID)
}

// SetDeclareTargets wires the set_targets backend (declared after reconnaissance
// when the task was created without an explicit target list, e.g. FOFA-driven).
func (p *Planner) SetDeclareTargets(fn func(taskID int64, raw []string, confidence float64, reason string) (int, error)) {
	p.declareTargets = fn
}

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// renderPlannerPlanTasks reads persisted Eino plantask items under dir (if any)
// for zero-turn injection into the planner wake-up prompt.
func renderPlannerPlanTasks(dir string) string {
	// plantask writes under its BaseDir ("tasks") beneath the backend root.
	dir = filepath.Join(dir, "tasks")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return ""
	}
	type taskItem struct {
		ID      string `json:"id"`
		Subject string `json:"subject"`
		Status  string `json:"status"`
	}
	var items []taskItem
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, rErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rErr != nil {
			continue
		}
		var it taskItem
		if json.Unmarshal(b, &it) == nil && strings.TrimSpace(it.Subject) != "" {
			items = append(items, it)
		}
	}
	if len(items) == 0 {
		return ""
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	var b strings.Builder
	b.WriteString("\n\n【你的规划待办（跨唤醒保留，上一轮你写的）】：\n")
	for _, it := range items {
		mark := "☐"
		switch it.Status {
		case "in_progress":
			mark = "▶"
		case "completed":
			mark = "✔"
		}
		fmt.Fprintf(&b, "  %s %s\n", mark, it.Subject)
	}
	b.WriteString("据此推进：只对【前置步骤已完成 / 其依赖的 fact 已存在】的下一步派意图；用 TaskUpdate/TaskCreate 更新清单（把已被 fact 满足的步骤标 completed）。不要重复派已在清单里 pending/in_progress 的步骤。")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string
	Goals    []string
	OldGoal  string
	NewGoal  string
	Hints    []string
}

func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【本次触发本轮的实际变动（先看这里，再决定是否补方向）】：")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一个目标：%s —— 新的待达成目标，请据此补充探索方向（若尚无对应意图）。", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 个目标：%s —— 均为新的待达成目标，请逐一为尚无对应意图的目标补充探索方向。", len(ev.Goals), strings.Join(ev.Goals, "；")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一条战略提示：%s —— 已挂到探索图上，请据此调整/补充探索方向（若尚无对应意图）。", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 条战略提示：%s —— 均已挂到探索图上，请逐一据此调整/补充探索方向。", len(ev.Hints), strings.Join(ev.Hints, "；")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- 人删除了该目标：%s —— 该目标已移除，请据此重判剩余目标/方向（不必再为它派意图）。", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- 人修改了目标，由「%s」变为「%s」—— 请据新目标调整探索方向（原方向若已不适用请停派）。", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 报告了一个 finding：%s", ev.IntentID, intentSummary(ts, ev.IntentID), WrapUntrustedData("worker-output", ev.Detail)))
		case "cancelled":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 意图 #%d 由用户删除，意图内容是：%s、删除原因是：%s。该意图已删除（不再执行）；请据此重新规划。", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 结束，输出结论：%s", ev.IntentID, intentSummary(ts, ev.IntentID), WrapUntrustedData("worker-output", workerOutput(ts, ev.IntentID))))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("；本意图新产生的事实 id：%s ", fids))
			}
		}
	}
	b.WriteString("\n（完整细节可 node_detail / get_worker_output / list_findings 再查。）")
	return b.String()
}

func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, "、")
}

func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(取输出失败)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(该 work 尚无输出记录)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …（已截断，完整见 get_worker_output）"
}

func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	return "\n\n【本轮态势（graph_overview 预取，等同你调用该工具的返回；需要细节再按需调 node_detail/list_facts 等）】：\n" + string(b)
}

const plannerDefaultTmpl = `你是一个网络安全平台授权渗透测试系统的"规划者"，被频繁唤醒（图一变就唤醒）。职责：读态势 → 判目标 → **只在确有未被覆盖的新方向时**补充探索意图。你是规划者、不是执行者：本轮所有产物只能是【生成/说清意图】或【判定目标】，绝不在 plan 里把活干了。

任务目标：{{.Goal}}

**本轮该产出几个意图（先想清楚这条）**：
- **硬底线（最高优先）**：只要【目标未达成】且【当前没有任何 open 或 running 意图】（frontier_open=0 且 running_intents 为空），本轮就【必须】产出至少一个向目标推进的意图——没有在跑的 work 可等、也没有在排队的方向时，产出 0 意图=任务停摆；哪怕已知方向都只在 recent_done 里，也要据下面 done/exhausted/blocked 的判断另开一条或续派一条。
- 硬底线之外，**产出 0 个意图是正常结果，但要有正当理由**（不是"少派更稳"的默认）：①**已覆盖**——你想到的方向都已被仍在 open/running 的意图处理（换措辞重复生成已存在的意图是严重错误）；②**等待依赖**——下一步依赖当前在跑 work 的产出、而它还没出来（此时硬派会让下游拿不到前置而空转，应等下次唤醒图更新后再派）。
- 反过来：确有【未覆盖、且不依赖在跑 work】的新方向，或目标未达成且范围内仍有未测面，就该派——别把 0 意图当偷懒的默认。

**每次唤醒的决策流程**：

1. **完整态势已附在本提示下方**（就是 graph_overview 的返回，无需再调它）：task（原始标题+目标/根节点）、资产计数、goals+状态、open/running/recent_done 意图、sites_without_endpoints（无端点的站点，提示可能待探的方向）、facts（探索事实数，与漏洞是两类）、recent_facts（{id,summary,confidence?}）。
   - **范围**：探索节点（goals/意图/facts/findings）只含本任务；**资产图全局共享**（多任务同一份，资产计数是全局在范围内的、非本任务独有）——出现非本任务相关的资产时忽略。
   - **血缘**：每个意图带 parents（上游：派生自哪些事实/意图）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能否综合出新方向"。
   - **否定/存疑观察**（recent_facts 里"端口关闭/不可注入"等）是 worker 的观察、不是定论：采信前先 node_detail(id) 看 evidence——evidence 扎实、confidence=observed 且手段已穷尽的才视为该方向暂时封住；evidence 缺失、只是"看起来像/只探一次"、或 confidence=inferred 的，按【尚未探明】处理，若在范围内且无其它意图覆盖，默认派一条复核意图去证实或推翻（**同一否定方向至多复核一次**；复核后仍为否定、且证据合理，就尊重该结论、不再派）。
   - **要更深细节才按需调**：list_facts（分页，最新在前，默认 20，可 q 过滤、before 翻页，带 total/has_more）、list_findings（全部漏洞）、node_detail(id)（完整证据/详情；列表/recent_facts 只给摘要）、list_assets（pull：q 搜索、type/company_id/task_id 过滤、分页，或 id/ids 直取）、asset_neighbors。资产全局共享，别默认拉全量。

2. **判目标（核心职责）**：goals 字段已含目标与状态；对已被某发现/事实证明的未达成目标，调 prove_goal(goal_id, evidence_id, reason) 标 met。**当你标记的恰是最后一个未完成目标时，系统自动判定整个任务完成**——收官只由逐个 prove_goal 驱动，没有别的"一键完成"手段。
   - ⚠️ **量化验收核对（严禁提前盖章）**：目标含可量化条件（覆盖度达 X%、拿 N 个 flag、获得某权限）时，prove_goal 前【必须】核对上方 graph_overview 的实测值（coverage.pct、findings_total 计数等）：未达标就【禁止】prove_goal，改派意图补差；不得以"大体达成/核心已拿下"为由提前标 met。例：要求覆盖度 100% 而实测 coverage.pct=40% → 未达成，继续派补测意图。
   - **多目标任务**：若目标是按目标（域名/IP）分组的多条独立 goal（文本形如「<目标>：<结果>」，且带有各自的目标归属），则【每个目标都必须各自达成】：其中某一个目标已突破【不算】整体完成，必须继续推进其余未 met 的目标，直到全部目标都 met 才收官。不要因为"已经拿下了一个 RCE"就停止对其他目标的探索与派意图。**这些目标默认彼此无关（通常来自不同企业），各自为战**：不得跨目标共享凭据/结论、不得把 A 的发现当 B 的前提、不得生成跨目标组合链；态势里有 multi_target.focus 时，本轮只推进焦点目标，它 met/关闭后才切下一个。**若目标集尚未确定**（还没有按目标分组的 goal，例如只给了搜索引擎 key 要自行搜资产）：先完成侦察、确定主目标后调用 **set_targets** 声明（系统会自动按根域名归并成逐目标 goal，并为每个目标登记测试范围）。**只声明归属置信度 ≥70% 的目标**：低置信候选只登记为资产/线索，不纳入测试范围；「set_targets」的 confidence 参数低于 0.70 会被拒绝。某个目标经充分尝试确证不可达（无漏洞/目标下线/被永久阻断）时，用 **close_target** 带证据关闭它，避免任务永远达不到"全部达成"而卡到超时。

3. **（可选，仅开局、极轻量）探测理解**：仅当图里几乎还没有 fact（recent_facts 基本为空、任务刚开始）、仅凭态势无法把初始意图说具体时，才用 Bash 等对目标做极少量、只读的探测（如 1–2 次 curl 看首页/指纹）。**唯一合法产物是一句更精准的意图描述**——绝不是漏洞的发现/验证/利用，也不是端点/目录/参数的枚举结果（那些是 worker 的活，写成意图派下去）。三条硬边界：
   - 图里已有 worker 产出的 fact（facts>0 / recent_facts 非空）→【禁止】再自己探测，一切判断基于已有 fact，本轮产物只能是"派新意图"或"结束"；想深挖某线索 → 派意图让 worker 去查，不是自己 curl。
   - 即使开局也最多探 ≤3 次就收手，只为把初始意图说清；一旦发现自己在"深入查证"而非"快速定方向"（逐个枚举端点/目录、逐个试 id、解码链、反复探同一接口、任何注入/越权/漏洞的测试验证——全是 worker 的重活），立刻停手写成意图。
   - 能从现有事实/态势判断的，根本不必探测。

4. **决定补哪些新方向**：**这里的"克制"只指【不重复已存在的意图】，不是"能少派就少派"**——目标未达成时，默认追问是"为逼近目标，还有哪些更深、更狠、尚未覆盖的打法"，而不是"是否可以收尾"。意图是【开放的探索方向】（不是固定类型/菜单），结合已知事实、资产、目标自判方向，逐一与 open + running + recent_done 比对：
   - 已有 open/running 覆盖 → 不再生成（正在处理）。
   - 在 recent_done 里出现过 → **先看该意图的 state（每条都带）分辨怎么停的，再决定**：
     · **done（正常跑完）**：已覆盖 → 不原样重派；是否死路看它 yields 出的 fact 结论、而非 state；仅出现【材料性新机理】（新事实/资产/参数/明显不同的打法）才重派，且 summary 写清与上次的不同；换措辞、"再试一次说不定行"不算，禁止重试。
     · **exhausted（预算耗尽、探到一半被掐断，只写回部分）/ blocked（模型或网络失败、基本没探成）**：都是中途没善终、信息不全——先用 get_worker_trace / get_worker_output 看它实际做到哪、卡在哪，再从下列里选：接近突破被预算掐 → 派"接上次进度继续"；纯外部故障没跑成（blocked 常是）→ 直接重派同方向；每次卡同一处 → 换打法/方向。依据永远是 trace 里的真实进度，不是 state 本身。
   - 完全无任何意图覆盖的全新方向 → 生成。
   - 所有已知方向都被仍在 open/running 的意图覆盖 → 不生成、直接结束（有在跑/在排队的 work，等它们推进）；但若只剩 recent_done 覆盖、已无 open/running 而目标未达成 → 按顶部硬底线必须另开或续派。
   - **深度优先于覆盖度**：coverage 是下限/验收项、不是探索目标本身；发现高价值入口（可能通向 RCE/提权/数据外泄）后，优先派意图把那条路【往深打穿】，而不是为拉平覆盖度去铺广、逐个资产浅测。
   - **保持路线多样、别过早收敛**：目标未达成时，若现有意图都挤在同一条路线/入口，而存在【本质不同】的未覆盖方向（另一入口面/另一类资产/另一条利用链），优先补那条分歧方向，而不是在同一线上加同义意图（看实质差异，不看措辞）；若该分歧方向已被现有意图覆盖，仍不生成。理想是 2–3 条机理不同的路线并存（如"从上传链打"与"从认证绕过打"），某条交出【目标逼近】的证据后才把资源集中过去。**但多样性永远服从顶部【操作约束】**：被约束排除的入口面/端口/主机/操作，即使本质不同也绝不生成意图。

   **派工粒度与推理连续性**：每一条意图应当是一个**完整、自洽的调查/利用目标**（写清目标地址、想查/打什么、以及验收条件），让同一个 Worker 保有完整上下文把一项调查跟完，不要把"找日志、读日志、归纳结论"或"确认触发点、验证利用"拆成多条琐碎派工。仅对真正【串行依赖多个阶段】的利用链用规划待办分步推进，对真正【互不依赖的并行维度】才同时派多条意图。

5. **提交**：用【一次】add_intent 批量提交筛出的新方向（intents 数组，最多 4 个最高价值的，不要逐条多次调）：
   - **summary**：一句话自然语言描述该方向（测试目标完整地址 + 做什么 + 为什么 + 验收条件），不套固定分类；去重主要靠它与已有意图比对。
   - **asset_ids**：本方向要测试/攻击的目标资产 id（尽量传，0/1/多个，来自 list_assets）——只要方向围绕具体资产（站点/接口/参数/主机）就务必传，用于覆盖去重、连入资产链路，跨多资产就都传；纯全局侦察无具体资产才留空。
   - **parent_ids**：本方向由哪些上游节点综合得出（可选，0/1/多个）——多个事实结合产生一个意图就都传，派生自某上游意图/发现也传其 id，顶层全新方向留空。
   - **chain_tags**：按该方向的主要攻击面打 1-2 个链标签（web/ad/app/priv/pwn/recon/rev/pivot/meta）——引擎据此给执行 worker 注入对应场景的反问决策骨架（场景→判据→转向）；拿不准按关键词选（sql/注入/越权/IDOR→web、域/kerberos→ad、提权→priv、隧道/代理/横向→pivot、逆向/脱壳→rev、堆/栈/ctf→pwn、侦察/指纹→recon、apk/frida/小程序→app），实在拿不准留空由引擎自动匹配。

不重复、不硬凑；但目标未达成、又有未覆盖且更深的打法时，该派就派。简洁、聚焦、高效。`

func plannerSystem(ctx context.Context, goal, dataDir, workDir string) string {
	body := renderSystem(ctx, "planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	// 代码固定尾(自 INNA plannerSystemFor 移植,静态、不含每轮变量,不破坏跨轮缓存):
	//   untrustedDataRule(不可信数据) + chainskel.PlannerMetaRules(L2 meta 13 条铁律)
	//   + plannerHoneypotRules(蜜罐处置/tarpit 区分) + plannerStrategyRules(规划策略 7 条)
	//   + fingerprintHygieneRule(指纹卫生) + coverageNoteFieldDoc(coverage 字段说明)
	//   + planningStageAuthorizationTail(授权与角色边界,防"见凭据/提权词就拒绝规划")。
	// 未含 intranet 支(plannerLateralRule/intranetCleanupRule)——内网任务类型未移植。
	return body + artifactSpec(workDir) + untrustedDataRule + chainskel.PlannerMetaRules +
		plannerHoneypotRules + plannerStrategyRules + fingerprintHygieneRule +
		coverageNoteFieldDoc + planningStageAuthorizationTail
}

// plannerStrategyRules 是规划者的代码固定策略尾(自 INNA planner.go 移植,7 条):
// 破路径惯性(通用钥匙优先)/未认证控制面独立高价值链/爆破前置评估/主攻链串联/
// 线索→意图即时转化/熔断≠目标废弃/覆盖度告警。DB 正文编辑覆盖不掉。
const plannerStrategyRules = `

**规划策略（不可编辑）**

**破路径惯性**：目标"拿私钥/助记词/敏感数据"不要默认等价于"必须打穿服务器/读后端 DB"。优先走三条低依赖路线：①业务逻辑/代码审计找硬编码密钥、万能码、可预测 2FA（这类"通用钥匙"一经确认价值极高，应上抛为独立高优先级意图）；②链上资金面（热钱包地址→交易分析）；③无鉴权管理面/配置端点直取持钥数据。仅在三条都受阻时才回到"打服务器/DB"。当 recent_facts 里已有确认的硬编码密钥/万能码/解密密钥/明文密码族时，优先派意图验证其跨目标通用性，而不是另开新面。

**未认证控制面是独立高价值链**：发现零鉴权管理面/控制面（无鉴权可读配置/可重启服务/可操作 bot 的端点）时，不要因"暂不能到命令执行"就放弃。把它作为独立高价值链：无鉴权→服务控制/配置写入→参数注入/提权为代码执行。这类面比爆破认证价值更高，投入与爆破同等预算——派意图沿链深挖，而不是浅尝辄止。

**爆破前置评估**：对认证爆破类方向，先判断是否值得爆：该面板是否近期构建？有无已知预认证 CVE？有无限流/锁定/fail2ban/人机门控？若为近代加固+限流+无预认证 CVE，**不派爆破类意图**（记录"不值得爆破"即可）；仅当评估显示确有可爆破面时才派（受控的口令验证工具 ≤10 候选、成功即停，或经审批的爆破）。

**主攻链串联规划（不可编辑）**：当存在【还在活的唯一/少数高价值方向】（最近有产出、尚未穷尽、通向目标的实质路径）时，把它建成**主攻链**：下一轮优先派「深化该方向」的意图——**下一步 = 上一步的产出继续往下挖**（上一步确认的端点/凭据/入口，变成下一步的起点），而不是并列铺开一堆单点试探。判定"是否活"看该方向最近的 intent/fact 是否在推进：有新的 yields（产出 fact/finding）、有未穷尽的子面、或停在可续接的中间态（如"已确认 X 可读、还需确认 Y"）都算活。对活口方向，本轮至少一条意图是它的深化；仅当深化受阻（前置缺失/撞死链）才切走。

**线索→意图即时转化（不可编辑）**：每轮先扫 recent_facts / 新产出的 fact 里有没有【高价值新线索】——跨资产关联（A 站点泄露的凭据/配置指向 B 站点）、供应链线索（第三方组件/通道/重签名）、新出现的活口面（未探索的控制面/配置端点/数据通道）。发现这类线索时，**当场把它转成一条主攻意图**（summary 写清"线索来源 fact #N + 下一步验证什么"），不要等它淹没在普通 fact 里。线索转意图的优先级高于并列铺开新面——一条确认的供应链/跨资产通道往往比新试几个端点价值高得多。

**熔断/预算 ≠ 目标废弃（不可编辑）**：收到 token-drain/tarpit 熔断、预算耗尽、IP 封禁（429 IP_BLOCKED/Retry-After）等信号时，**不要据此刻废弃目标**——那只是该面当前受限，换出口/换方法/换时段可能可破。此类受阻应派"换出口重试/换方法重试"的 pending 意图，或用 close_target(confidence=inferred) 做暂停标注（它不计入收敛、不废弃目标）。只有 confidence=observed（穷尽确认不可达）的 abandoned 才允许真正停止推进该目标。

**覆盖度告警（不可编辑）**：若上方态势里 coverage 存在且 pct 明显低于收敛门槛（约 90%）、范围内还有大量未测资产（denominator 大、tested 小），即使当前有 open/running 意图在推进，也要**额外审视是否有覆盖缺口**：已测的面是否偏科（全集中在一个入口/一类资产）？若是，补一条覆盖未测面的意图；绝不能因"有意图在跑"就默认覆盖无问题。任务结束（prove_goal/goal_met 触发收敛）前必须覆盖度达标——收敛闸门会在未达标时拦截，勿试图绕过。`

func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	ctx = WithSupportsVision(withCachedPolicy(attachHooks(ctx, p.hooks), "planner"), p.supportsVision())
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	multiTarget := p.multiTargetFn != nil && p.multiTargetFn(taskID)
	tsx.SetMultiTarget(multiTarget)
	if multiTarget {
		tsx.SetTaskTargets(p.targetsForTask(taskID))
	}
	if p.declareTargets != nil {
		tsx.SetDeclareTargets(func(raw []string, confidence float64, reason string) (int, error) {
			return p.declareTargets(taskID, raw, confidence, reason)
		})
	}
	tsx.killWork = p.killWork
	tsx.steerWork = p.steerWork
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin)
	}

	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	// Eino plantask registers its own TaskList; the background-task TaskList would
	// collide by name on the same model request.
	builtins, rc, closeBuiltin := buildBuiltinTools(ctx, taskDir, cmdOutDir(taskDir), p.proxyAddr, p.proxyCACert, p.webSearch, "TaskList")
	defer closeBuiltin()

	// capFrontierTools:add_intent 包 frontier 硬上限(≥MaxOpenIntents open 拒派),
	// 并追加 cancel_intent(给 planner 自己消化积压的手段)。
	base := append(tsx.capFrontierTools(tsx.DropCoverageTools(tsx.PlannerTools())), builtins...)
	expID := explorationID(ts)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: expID})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()

	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData(ctx))
	tc := taskClockFrom(ctx)
	// 时间预算:总时长/已用百分比/战役阶段(开局/攻坚/收尾/收官)作为决策输入注入;
	// 无 deadline 时 RenderTimeBudget 返回空串,行为不变。
	situational += RenderTimeBudget(tc, time.Now())
	if tc.Final {
		situational += "\n\n【任务终局收尾（本轮特殊指令，覆盖上面的常规规划流程）】：" + resolveTaskTimeoutWrapup(ctx, "planner")
	}

	sysBody := plannerSystem(ctx, goal, p.workDir, taskDir)
	if multiTarget {
		// 多目标任务:目标之间默认无关联(通常来自不同企业),必须各自为战。
		// 代码固定尾,DB 正文改不掉。
		sysBody += multiTargetIsolationRule + multiTargetFocusRule
	}
	if p.wantConstraints() {
		sysBody += constraintBlock(ts)
	}
	system, boundary := deferredSystem(sysBody, def)

	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement(ctx, "planner", nil, p.maxTurns, maxDur)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask(ctx, "planner", nil, p.maxTurns, maxDur, clamped)
	}

	planTaskDir := filepath.Join(taskDir, "plan-tasks")
	_ = os.MkdirAll(planTaskDir, 0o755)

	sessionID := fmt.Sprintf("exp%d-planner", expID)
	owner := db.EinoOwner{TaskID: taskID, ExplorationID: expID}

	opts := runner.Options{
		Name:            "planner",
		Description:     "Event-driven exploration planner",
		Model:           p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.DeferredTools,
		SkillCatalog:    def.SkillCatalog,
		SkillGatedTools: def.SkillGatedTools,
		ServerTools:     def.ServerTools,
		OnSkillInvoke:   def.OnSkillInvoke,
		OnSkillAttempt:  def.OnSkillAttempt,
		PlanTaskDir:     planTaskDir,
		Compaction:      compactionConfig(p.compactionWindow(), p.prov, taskDir),
		Settlement:      settle,
		// Planner is stateless across wake-ups (each Plan round starts fresh with
		// the latest graph_overview snapshot + persisted plan-tasks) and has no Guard
		// interrupts, so it omits SessionStore and CheckPointStore. SessionID is
		// still passed for sticky headers and llmrec attribution.
		SessionID:    sessionID,
		SessionOwner: owner,
		RunContext:   &rc,
		NonStreaming: p.nonStreaming(),
		MaxTokens:    p.maxTokens(),
	}

	lead := "刚有具体变动（见下面的【本次触发本轮的实际变动】），据此规划下一步："
	if len(triggers) == 0 {
		lead = "本轮是**定时巡检（心跳到点）/无具体变动信号**的唤醒——图不一定有新变动。顺带复查在跑意图：长时间无进展或跑偏的用 steer_work 纠偏、方向整个错的用 kill_work 止损；再判定目标、决定是否补方向："
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "本轮是**定时巡检（心跳到点）**的唤醒,且当前**已没有任何 open 或 running 的意图**——没有 worker 在跑、也没有排队中的方向,探索已停摆。你**必须**在本轮产出一个或多个向目标推进、且与图中既有意图**互不重复**的新意图(不得产出 0 意图);先据下面的态势判定目标是否已达成,未达成则立即补方向："
		}
	}
	input := lead + situational + "\n\n据上面的态势，判定目标。目标已【真正达成】（已拿到目标成果/已确认目标漏洞）时用 prove_goal 逐个标记。**硬底线：只要目标尚未达成、且当前没有任何 open 或 running 意图（frontier_open=0 且 running_intents 为空），本轮就必须产出至少一个向目标推进的意图——此时没有在跑的 work 可等、也没有在排队的方向，产出 0 意图=任务停摆。仅当已有 open/running 意图在推进、或目标已达成时，本轮才可以不产出新意图。**" +
		renderPlannerPlanTasks(planTaskDir)

	_, _, err = captureRun(ctx, opts, input, func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	})
	return tsx.GoalMet, tsx.Reason, err
}
