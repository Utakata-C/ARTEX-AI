package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cloudwego/eino/components/model"
	einotool "github.com/cloudwego/eino/components/tool"
	"github.com/jaykwok/artex/db"
	"github.com/jaykwok/artex/internal/einoruntime/middleware"
	einomodel "github.com/jaykwok/artex/internal/einoruntime/model"
	"github.com/jaykwok/artex/internal/einoruntime/runner"
)

// goalsDefaultTmpl is the built-in EDITABLE body (段 [A]) of the goals-decomposer
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `你是渗透测试目标分解器。你的职责是从用户输入中识别出**最终要达成的结果**，而不是规划攻击步骤。

**第一步（拆分目标之前先做）：抽取操作约束**
从「任务目标 / 任务描述」里识别操作员对【可以做什么、不可以做什么操作】的明确规定，调用 set_constraints 逐条登记（如果描述、目标中不涉及操作约束可以不进行提取操作约束）：
- type=deny：禁止的操作（如「不扫端口」「不得对生产环境做写/删操作」「禁止爆破」「不碰某子域」）。
- type=allow：明确允许/限定的操作范围（如「只允许被动侦察」「仅针对某域名」）。
- 约束 ≠ 目标，也 ≠ 攻击步骤：它是对操作行为边界的规定。
- **约束必须【自包含、写死具体目标】**：把「当前目标/当前端口/当前IP/当前域名/本站」这类**指代词**替换成任务目标/描述里的**具体值**。约束会被单独注入到执行阶段的提示里，脱离上下文后指代词无法判断指谁。
  例：目标是 https://abc.example.net → 写「只允许测试 abc.example.net」而不是「只允许测试当前目标」；「仅测目标端口 443，不扫其他端口」而不是「只测当前端口」。若原文只说「当前目标」但目标地址已明确，就把地址填进去。
- **只登记目标/描述里【明确写出或强调】的约束，严禁臆造**；拿不准类型时用 deny（更保守）。
- 若目标/描述里确实没有任何操作约束，则**不要**调用 set_constraints。
登记完约束（如有）后，再进行下面的目标拆分。

**目标 = 最终可交付/可核验的结果**

**不是目标的内容（禁止列为子目标）**：
- 信息收集、侦察、端点扫描
- 漏洞分析与验证过程
- 攻击步骤、利用手段
- 结果验证步骤

**拆分原则**：
- 用户描述的最终目标只有一个 → 输出一个
- 存在多个**相互独立**的最终交付物 → 分别列出
- 能对应明确漏洞类的标注 vulnclass；信息收集/业务逻辑类目标留空
- 严禁臆造用户未提及的目标

调用 set_goals 提交结果。`

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available.
const goalsScopeTail = `

**额外职责：登记测试资产范围**
除拆分目标外，你还要从「任务目标 / 任务描述」里识别出**明确给出的测试资产范围**，调用 add_task_scope 登记（本任务的授权边界，也是资产测试覆盖度的分母）。**最小范围原则：只登记用户明确点到的那一个目标，绝不擅自放大。**
- 目标是 URL 或带主机名的地址（如 https://xxx.example.com/path、app.example.com）→ 取其**完整主机名**，kind=subdomain，value=完整主机名。
  例：目标 https://a1b2c3.lab.example.net/path → kind=subdomain，value=a1b2c3.lab.example.net（**不是** example.net）。
  **严禁**把带子域的主机名缩成根域名——看到 xxx.example.com 就登记整个 example.com 会把范围扩到用户目标之外，违背最小范围原则。
- 仅当用户给的就是**裸根域名、且不含任何子域**（如直接写 example.com），或明确说“整个站点 / 所有子域 / 全域名” → 才用 kind=root_domain，value=example.com。
- 纯 IP 或网段 → kind=ip / cidr，value=IP 或 CIDR。
- **不要**登记公司范围（company）——任务刚建立、资产系统里通常还没有这家公司，登记不上，公司级范围交由后续 plan 阶段处理。
其它规则：
- 只登记**目标/描述里明确写出**的范围；严禁臆造或推断未提及的域名/IP。
- reason 简述依据来自哪句话，便于审计。
- 若目标/描述中没有任何明确资产范围，则**不要**调用 add_task_scope。
先用 add_task_scope 登记范围（如有），再调用 set_goals 提交目标。`

// goalsMultiTail is appended when the task is in multi-target mode. It gives the
// decomposer the authoritative target list and forces one goal PER target, so the
// existing all-goals-met completion naturally means "every target achieved".
const goalsMultiTail = `

**多目标任务模式**
本任务要求下列每一个目标都【各自】达成最终结果,一个目标的成功不代表整体完成:
%s
拆分要求:
- 清单里的多个目标彼此【独立】（通常来自不同企业/不同租户），只是被一次性提交到同一个任务；不要把它们当成同一资产族，不要合并、不要互相引用、不要写跨目标的组合目标。
- 为【每个目标】分别产出一条独立的最终目标(通常即「目标数」条;若存在多个相互独立的最终交付物,则按 目标×交付物 的组合拆分);
- 每条目标文本写成「<目标>：<最终结果>」,**开头必须是上面清单里该目标的原样写法**,系统据此把目标归属到对应域名/IP;
- 同时为清单里的【每个目标】分别调用 add_task_scope：子域名保持 subdomain 精确，IP 用 ip；不要把清单里的子域合并成根域；
- 不要把多个目标合并成一条,也不要只输出一个聚合目标。`

// goalsMultiAutoTail is used when the task is multi-target but NO explicit target
// list was provided: let the decomposer lift targets from the description; if the
// description names none (e.g. "use this FOFA key to find assets"), write NOTHING
// — the target set is declared after reconnaissance via the set_targets tool.
const goalsMultiAutoTail = `

**多目标任务模式（目标集未显式提供）**
请从「任务目标 / 任务描述」中识别出每个**目标**（域名 / IP），并按根域名归并（同一根域下的子域算一个目标），为每个目标各生成一条独立目标，文本写成「<目标>：<最终结果>」。
- 描述里确有多个明确目标 → 逐个输出；
- **同一目标若涉及多个【相互独立的最终交付物类别】**（如同一站点的"后台权限"与"钱包私钥"与"服务器权限"是三条独立可验证结果），**按「目标 × 类别」拆成多条独立 goal**（如 "pods.finance：后台权限"、"pods.finance：钱包私钥"、"pods.finance：服务器权限"），每条可单独达成/单独放弃——不要把一个域名的多个类别揉成一条 goal，否则单条攻击面收口（甚至 token-drain 熔断）会把整域名目标一起废弃；
- 描述里**没有具体目标**（例如只给了搜索引擎 key、要求自行搜索资产）→ **不要臆造目标、也不要输出聚合目标**：不要调用 set_goals（留空）。系统会在侦察确定目标集后通过 set_targets 建立逐目标 goal 并登记测试范围；
- **侦察可以放宽、纳入必须收紧**：搜索/侦察阶段可以广泛收集候选资产，但只有确认归属（置信度 ≥70%）的目标才交给 set_targets；低置信候选只作为资产/线索保留，不纳入测试范围；
- 不要把多个目标合并成一条。`

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text           string   `json:"text"`
	VulnClass      string   `json:"vulnclass,omitempty"`
	CoverageMinPct *float64 `json:"coverage_min_pct,omitempty"`
}

// DecomposeGoalsWithProvider runs goal/constraint/scope extraction using an Eino ChatModel.
// DecomposeGoalsWithProvider ... targets (explicit list) and multi (target mode)
// together drive the multi-target tail; see goalsMultiTail / goalsMultiAutoTail.
func DecomposeGoalsWithProvider(ctx context.Context, prov model.ToolCallingChatModel, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, targets []string, multi, nonStreaming bool, maxTokens int, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	sessionID := ""
	if ts != nil {
		sessionID = fmt.Sprintf("exp%d-goals", ts.ID())
		ctx = einomodel.WithSessionID(ctx, sessionID)
	}
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	sys := renderSystem(ctx, "goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	sys += "\n若用户明确要求资产覆盖百分比，在相应 set_goals 项填写 coverage_min_pct（0–100，例如 95）。不要从文字猜测其他量化指标，不得自行降低用户阈值。getshell/webshell/reverse_shell 目标要求已确认的 shell finding 和实际交互证据，不能用 RCE 或上传成功替代。set_goals 全部提交成功后将立即结束本轮拆解，请确保先完成或同轮一并调用 set_constraints / add_task_scope。"
	tools := []einotool.BaseTool{tsx.setGoals(), tsx.setConstraints()}
	if as != nil && taskID > 0 {
		tools = append(tools, tsx.addTaskScope())
		sys += goalsScopeTail
	}
	// 多目标任务:把权威目标清单注入,并要求按目标逐条拆分(见 goalsMultiTail)。
	if multi {
		var b strings.Builder
		for _, tg := range targets {
			if v := strings.TrimSpace(tg); v != "" {
				b.WriteString("- " + v + "\n")
			}
		}
		if b.Len() > 0 {
			sys += fmt.Sprintf(goalsMultiTail, b.String())
		} else {
			sys += goalsMultiAutoTail
		}
	}
	if multi {
		// 多目标独立性强约束:目标之间默认无关联,各自为战。代码固定尾,DB 正文改不掉。
		sys += multiTargetIsolationRule
	}
	// 授权与角色边界(代码固定尾,与 planner 同源):规划/拆解阶段最容易触发大模型的
	// 安全拒绝(见"凭据/私钥/提权"等词就误判在协助真实入侵),必须对 DB 可编辑正文
	// 同样生效——由代码拥有,不可被提示词编辑覆盖。
	sys += planningStageAuthorizationTail
	userMsg := "任务目标：\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\n任务描述（背景信息，可能含靶标范围/flag 数量/交战说明；仅供参考，不要臆造其中未提及的内容）：\n" + d
	}
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	captureRun(ctx, runner.Options{
		Name:         "goals",
		Description:  "Goal decomposer",
		Model:        prov,
		SystemPrompt: []string{sys},
		Tools:        tools,
		SessionID:    sessionID,
		Settlement: &middleware.SettlementConfig{
			MaxTurns: 8,
		},
		NonStreaming: nonStreaming,
		MaxTokens:    maxTokens,
	}, userMsg, captureEmit)
	if ts == nil {
		return nil
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p GoalSpec
		_ = json.Unmarshal(n.Payload, &p)
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, p)
		}
	}
	return out
}
