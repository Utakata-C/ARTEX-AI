package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/jaykwok/artex/agent"
	"github.com/jaykwok/artex/db"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared post-creation sequence for a task created via ANY
// path (HTTP createTask 或 orchestration spawn_task),避免两处复制粘贴:
//  1. seed 根资产,喂给事件驱动 loop;
//  2. 可选种子意图,worker 免等首轮 planner 直接开跑;
//  3. 后台异步做目标分解(发「第 0 轮目标拆解」round + LLM 分解步骤 + 逐条 goal,页面可见),
//     分解完再 engine.Run —— 引擎在 goal 节点就绪后才启动,避免 planner 抢在 goal 之前跑的竞态。
//
// 异步(goroutine)所以调用方立即返回,两条路径行为一致:秒建任务、后台拆目标。
func (s *Server) launchTask(t *Task, seedText string, seedFirstIntent bool) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seed(t, seedText)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s 启动失败: %v", t.ID, err)
	}
}

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: "第 0 轮目标拆解"})
	goals := s.createGoals(ctx, t, func(r db.Activity) {
		s.engine.emitActivity(t, r)
	})
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.Run(s.ctx, t)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	// Deletion temporarily pauses the Engine but has not committed yet. Preserve
	// the task's slot until SQLite deletion succeeds; otherwise FIFO promotion
	// during the drain window could over-admit if deletion later aborts and the
	// persisted running task is restored.
	if s.engine.IsDeleting(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

// admitTask is the single admission path for new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a freshly-created task and resume otherwise.
func (s *Server) admitTask(t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(t, mode, false)
}

// admitPausedTask is the task-control resume path. The paused precondition is
// checked under the same scheduler lock as admission so a concurrent pause,
// dequeue or FIFO promotion cannot leave database and Engine state divergent.
func (s *Server) admitPausedTask(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", true)
}

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	if mode != "bootstrap" {
		mode = "resume"
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Delete installs its barrier under concMu as well. Re-resolve after acquiring
	// the lock so a request that captured a task pointer before successful deletion
	// cannot revive that stale handle after StopTask clears its Engine maps.
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	if requirePaused {
		if isTerminalStatus(lifecycle.Status) {
			return false, fmt.Errorf("终态任务不能执行继续")
		}
		if !lifecycle.Paused {
			return false, fmt.Errorf("仅已暂停的任务可以继续")
		}
		mode = s.resumeAdmissionMode(t)
	}
	wasTerminal := isTerminalStatus(lifecycle.Status)
	wasPaused := lifecycle.Paused || s.engine.IsPaused(t.ID)
	wasQueued := lifecycle.Queued
	engineWasPaused := s.engine.IsPaused(t.ID)
	enabled, limit := s.m.ConcurrencyLimit()
	ready := s.engine.ReadyFor(t)

	// Work added to a task that is already admitted only needs a wake-up. This
	// matters when the configured limit was lowered below the current running
	// count: an existing task must not suddenly mark itself queued while its
	// planner/workers are still live. Still compare-and-commit the persisted
	// status: a concurrent terminal transition must win instead of being silently
	// reported as a successful follow-up admission.
	if !wasTerminal && !wasPaused && !wasQueued && s.engine.Started(t.ID) && (!enabled || ready) {
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false); err != nil {
			return false, err
		}
		s.startAdmittedTask(t, "resume")
		return false, nil
	}

	// Preserve the original first-run mode across repeated admissions. Legacy
	// queued rows have an empty queue_mode, so infer bootstrap from their graph.
	if wasQueued {
		switch lifecycle.QueueMode {
		case "bootstrap":
			mode = "bootstrap"
		case "":
			mode = s.resumeAdmissionMode(t)
		}
	}

	readyBacklog := enabled && s.hasReadyQueuedTask(t.ID)
	atCapacity := enabled && s.runningTaskCount(t.ID) >= limit
	shouldQueue := enabled && (!ready || readyBacklog || atCapacity)

	// Install the execution barrier before reviving a terminal/paused task. Without
	// this ordering, its already-running worker loops can claim the newly-opened
	// intent in the gap between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued {
		s.engine.Pause(t.ID, agent.Causef("queued_for_admission", "任务等待运行准入",
			"任务正在等待并发队列或准入状态提交，本次执行已停止；只有获得运行槽后才会重新领取意图"))
	}

	status := lifecycle.Status
	if wasTerminal {
		status = "running"
		// Finish the old coordinator while the task is still terminal. Its timer
		// or final planner round must not settle the next run after admission.
		s.engine.stopDeadlineCoordinator(t.ID)
	}
	if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, status, shouldQueue, mode, wasQueued); err != nil {
		if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	if wasTerminal {
		// ApplyTaskAdmission reset the previous run's persisted clock. Clear the
		// matching Engine gates before either parking it in FIFO or starting work;
		// otherwise the old settling flag would make every worker skip forever.
		s.engine.resetTerminalRevival(t.ID)
	}
	if shouldQueue {
		if !wasQueued {
			summary := fmt.Sprintf("已排队：达到并发上限 %d，等待空位后自动开始", limit)
			switch {
			case !ready:
				summary = "已排队：当前没有可运行的 LLM 配置，配置恢复后自动开始"
			case readyBacklog:
				summary = "已排队：已有更早的任务等待运行，将按 FIFO 顺序自动开始"
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return true, nil
	}
	s.startAdmittedTask(t, mode)
	return false, nil
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) {
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return
		}
		// A first-run task may have kept the Engine pause barrier while waiting
		// in the concurrency queue. Clear it only after operation admission, or
		// startTaskEngine's first execContextFor call would return a cancelled
		// context and silently strand the dequeued task.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(t)
		}()
		return
	}
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	// Run returns early for an already-started task. Explicitly ensure a timeout
	// coordinator exists after resume; resetTerminalRevival cleared the completed
	// coordinator's marker and the next real call will stamp a fresh deadline.
	s.engine.startDeadlineCoordinator(s.ctx, t)
}

func (s *Server) reconcileConcurrency() {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	enabled, limit := s.m.ConcurrencyLimit()

	// A task whose provider chain becomes unavailable cannot do useful work and
	// must not reserve a limited running slot forever. Park it persistently so a
	// later profile edit/recovery can re-enter through the same FIFO path.
	if enabled {
		for _, task := range s.m.List() {
			lifecycle := task.lifecycleSnapshot()
			if lifecycle.Queued || lifecycle.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
				isTerminalStatus(lifecycle.Status) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
				continue
			}
			mode := s.resumeAdmissionMode(task)
			s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM 不可用，任务进入等待队列",
				"任务当前无法解析可运行的 Planner/Worker LLM，已释放并发槽；配置恢复后按队列顺序继续"))
			if err := s.m.EnqueueTask(task.ID, mode); err != nil {
				s.engine.Resume(task)
				log.Printf("[concurrency] task %s 因 LLM 不可用入队失败: %v", task.ID, err)
				continue
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
				Summary: "已排队：当前没有可运行的 LLM 配置，配置恢复后自动开始"})
		}
	}

	type queuedTask struct {
		task      *Task
		lifecycle taskLifecycleState
	}
	queued := []queuedTask{}
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	sort.SliceStable(queued, func(i, j int) bool {
		left, right := queued[i].lifecycle.QueuedAt, queued[j].lifecycle.QueuedAt
		if left == 0 {
			left = queued[i].task.CreatedAt * int64(1e9)
		}
		if right == 0 {
			right = queued[j].task.CreatedAt * int64(1e9)
		}
		if left != right {
			return left < right
		}
		// Old rows may not have queued_at and task creation timestamps are only
		// kept to second precision in memory. Task ids are monotonic, providing a
		// deterministic oldest-first fallback for those ties.
		leftID, leftErr := strconv.ParseInt(queued[i].task.ID, 10, 64)
		rightID, rightErr := strconv.ParseInt(queued[j].task.ID, 10, 64)
		if leftErr == nil && rightErr == nil {
			return leftID < rightID
		}
		return queued[i].task.ID < queued[j].task.ID
	})
	slots := len(queued)
	if enabled {
		slots = limit - s.runningTaskCount("")
	}
	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task := entry.task
		lifecycle := task.lifecycleSnapshot()
		// Keep FIFO order, but do not consume a concurrency slot for a task
		// whose explicit chain/global provider is unavailable. It will be retried
		// after the user configures or resets its LLM chain.
		if lifecycle.Paused || (enabled && !s.engine.ReadyFor(task)) {
			continue
		}
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(task.ID, lifecycle.Status, lifecycle.Status, false, mode, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.startAdmittedTask(task, mode)
		s.engine.decInflight(task.ID)
		slots--
	}
}

// reviveTask 让一个已停下的任务重新跑起来:把终态(done/failed/timeout)拉回 running、
// 解除暂停,并(重)启动引擎循环 + 唤醒。已在 running 且未暂停的任务:只剩 Run 里的一次
// Notify,近乎无副作用。用于「主 agent set_goals 新增目标」和「重跑 blocked 意图」两处。
//
// 为什么必须显式复活:planner/worker 循环的终态门(engine.go)会吞掉普通 notify——光改
// 图 + Notify 唤不醒已判完成的任务;重启后终态任务的 goroutine 也可能已不在,故还要 Run。
func (s *Server) reviveTask(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s 恢复失败: %v", t.ID, err)
	}
}

// createGoals materializes the goal node(s) under the task root (rel objective).
// Decomposition is done ENTIRELY by the LLM (the project requires an LLM). There is
// no rule-based fallback splitter — it only ever produced garbage (shredded URLs,
// meaningless 2-way splits). If the LLM yields nothing (an error), the raw task goal
// is used verbatim as a single goal so the task still has something to judge against.
// Returns the seeded specs so callers can emit activity records for them.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) []goalSpec {
	if t == nil {
		return nil
	}
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() — the LLM is configured via the UI (DB profile), not env vars,
	// so FromEnv returned empty and every task silently fell back to the crude rule
	// splitter (which shredded URLs / made meaningless 2-way splits).
	var specs []goalSpec
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	// 多目标任务:从任务行读创建时填的权威目标清单;读不到/非 multi 退回单目标。
	targetMode, rawTargets := "single", []string(nil)
	if s.m != nil && s.m.pg != nil {
		if pgTask, err := s.m.pg.GetTask(taskID); err == nil && pgTask != nil {
			targetMode = db.NormalizeTargetMode(pgTask.TargetMode)
			rawTargets = db.NormalizeTargets(pgTask.Targets)
		}
	}
	// goal 粒度按根域归并（同一企业的多个子域 = 一个目标），但范围登记保留用户
	// 提交的原始粒度（子域仍精确），避免把授权边界放宽到整个根域。
	targets := db.GroupTargetsByRoot(rawTargets)
	multiMode := targetMode == "multi"
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	decomposed := agent.DecomposeGoalsWithProvider(agent.WithRuntimeHooks(ctx, s.agentHooks), goalRuntime, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, targets, multiMode, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), emit)
	s.engine.EndLLMCall(t.ID)
	for _, g := range decomposed {
		if strings.TrimSpace(g.Text) != "" {
			specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
		}
	}
	if len(specs) == 0 && !multiMode {
		// No decomposed goals (LLM error / no provider): use the raw task goal verbatim
		// as a single goal so the task still has something to judge against. This is the
		// only path that writes here — decomposed goals are already persisted by the tool.
		// 多目标模式跳过此回退:下面的逐目标展开会为每个目标各建一条 goal。
		if g := strings.TrimSpace(t.Goal); g != "" {
			log.Printf("[goals] task %s: LLM 目标拆解无产出，回退为「原始目标作为单目标」", t.ID)
			origin, _ := t.Store.OriginFactID()
			id, _ := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
			if origin > 0 && id > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, id) // goal descends from the task root (origin fact)
			}
			specs = []goalSpec{{Text: g}}
		}
	}
	if multiMode {
		if len(targets) > 0 {
			// 范围登记用用户提交的原始粒度（子域保持精确），再由归并后的目标建 goal。
			if taskID > 0 {
				s.ensureTargetScopes(taskID, rawTargets, "manual", "任务创建时声明的目标清单")
			}
			// 逐目标展开:LLM 已按目标拆的会被打上 target 标记;缺失的目标用原始目标补齐,
			// 保证每个目标都有独立 goal —— 于是「全部 goal 都 met 才收官」天然等于
			// 「每个目标都各自达成」,单域成功不再触发整体完成。
			specs = s.expandMultiTargetGoals(t, targets, specs)
		} else {
			// 目标清单未提供:从拆解器写出的「<目标>：<结果>」里抽取目标并打标;
			// 抽不出(FOFA 等侦察后才知道目标)就留空,等 set_targets 声明。
			s.deriveAndStampTargets(t)
		}
	}
	return specs
}

// ensureTargetScopes 把一批用户/Agent 声明的目标登记为 task_scope（授权边界 +
// 覆盖度分母）。kind 由 InferScopeKind 按目标原样推断：裸根域→root_domain（覆盖子域），
// 带子域→subdomain（精确），IP/CIDR 原样。已存在的行由唯一索引幂等忽略。
func (s *Server) ensureTargetScopes(taskID int64, targets []string, source, reason string) {
	if s == nil || s.m == nil || taskID <= 0 {
		return
	}
	as := s.m.Assets()
	if as == nil {
		return
	}
	for _, raw := range db.NormalizeTargets(targets) {
		kind, value, ok := db.InferScopeKind(raw)
		if !ok {
			log.Printf("[scope] task %d 目标 %q 无法识别为域名/IP/CIDR，跳过范围登记", taskID, raw)
			continue
		}
		if _, err := as.AddAgentScope(taskID, kind, value, strings.TrimSpace(reason), source); err != nil {
			log.Printf("[scope] task %d 登记目标 %s=%s 失败: %v", taskID, kind, value, err)
		}
	}
}

// deriveAndStampTargets 从已写出的 goal 文本里抽取目标(「<目标>：<结果>」的前缀),
// 按根域名归并后给每条 goal 打 payload.target。抽不出就让目标集保持为空。
func (s *Server) deriveAndStampTargets(t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	nodes, _ := t.Store.ListByKind(db.KindGoal, 10000)
	var raw []string
	for _, n := range nodes {
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if pre := targetPrefix(p.Text); pre != "" {
			raw = append(raw, pre)
		}
	}
	targets := db.GroupTargetsByRoot(raw)
	for _, n := range nodes {
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if m := matchDeclaredTarget(p.Text, targets); m != "" {
			_ = t.Store.SetNodePayloadField(n.ID, "target", m)
		}
	}
}

// targetPrefix 取「<目标>：<结果>」里的目标部分;不像主机名(含空格/无点)时返回空。
func targetPrefix(text string) string {
	for _, sep := range []string{"：", ":"} {
		if i := strings.Index(text, sep); i > 0 {
			v := strings.TrimSpace(text[:i])
			if v == "" || strings.ContainsAny(v, " \t") {
				return ""
			}
			if net.ParseIP(v) != nil || strings.Contains(v, ".") {
				return v
			}
			return ""
		}
	}
	return ""
}

// taskMultiTarget 报告某任务是否为多目标模式(planner 工具集据此启用逐目标门禁)。
func (s *Server) taskMultiTarget(taskID int64) bool {
	if taskID <= 0 || s.m == nil || s.m.pg == nil {
		return false
	}
	t, err := s.m.pg.GetTask(taskID)
	if err != nil || t == nil {
		return false
	}
	return db.NormalizeTargetMode(t.TargetMode) == "multi"
}

// taskTargets 返回多目标任务的权威目标清单（按根域归并，保持用户提交顺序）。
// 非多目标任务 / 目标集尚未声明时返回 nil。
func (s *Server) taskTargets(taskID int64) []string {
	if taskID <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	t, err := s.m.pg.GetTask(taskID)
	if err != nil || t == nil {
		return nil
	}
	if db.NormalizeTargetMode(t.TargetMode) != "multi" {
		return nil
	}
	return db.GroupTargetsByRoot(t.Targets)
}

// declareTargets 是 set_targets 工具的后端:按根域名归并 → 写回任务 targets →
// 为尚未覆盖的目标补建逐目标 goal → 为每个目标登记测试范围（授权边界）。
// confidence < 0.70 直接拒绝：侦察可以放宽，纳入测试必须收紧。
func (s *Server) declareTargets(taskID int64, raw []string, confidence float64, reason string) (int, error) {
	if s.m == nil || s.m.pg == nil {
		return 0, fmt.Errorf("数据库不可用")
	}
	if confidence <= 0 {
		confidence = 0.70
	}
	if confidence < 0.70 {
		return 0, fmt.Errorf("归属置信度 %.2f < 0.70，先补充归属证据再声明目标", confidence)
	}
	dt, err := s.m.pg.GetTask(taskID)
	if err != nil {
		return 0, err
	}
	if dt == nil {
		return 0, fmt.Errorf("任务 %d 不存在", taskID)
	}
	if db.NormalizeTargetMode(dt.TargetMode) != "multi" {
		return 0, fmt.Errorf("当前任务不是多目标模式,无需 set_targets")
	}
	targets := db.GroupTargetsByRoot(raw)
	if len(targets) == 0 {
		return 0, fmt.Errorf("需要至少一个目标")
	}
	if err := s.m.pg.SetTaskTargets(taskID, targets); err != nil {
		return 0, err
	}
	scopeReason := fmt.Sprintf("set_targets 置信度 %.2f", confidence)
	if r := strings.TrimSpace(reason); r != "" {
		scopeReason += "：" + r
	}
	s.ensureTargetScopes(taskID, targets, "agent", scopeReason)
	mt, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || mt.Store == nil {
		return 0, nil
	}
	return s.expandTargetGoals(mt, targets), nil
}

// expandTargetGoals 为未被任何 goal 覆盖的目标补建 goal,并给已有 goal 打标。
func (s *Server) expandTargetGoals(t *Task, targets []string) int {
	if t == nil || t.Store == nil {
		return 0
	}
	nodes, _ := t.Store.ListByKind(db.KindGoal, 10000)
	covered := map[string]bool{}
	for _, n := range nodes {
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if m := matchDeclaredTarget(p.Text, targets); m != "" {
			covered[strings.ToLower(m)] = true
			_ = t.Store.SetNodePayloadField(n.ID, "target", m)
		}
	}
	rawGoal := strings.TrimSpace(t.Goal)
	origin, _ := t.Store.OriginFactID()
	created := 0
	for _, tg := range targets {
		if covered[strings.ToLower(tg)] {
			continue
		}
		text := tg + "：" + rawGoal
		id, err := t.Store.AddNode(db.KindGoal, map[string]any{"text": text, "target": tg}, 0, "open", "system", nil)
		if err != nil || id == 0 {
			continue
		}
		if origin > 0 {
			_ = t.Store.Link(origin, db.RelSpawns, id)
		}
		created++
	}
	return created
}

// expandMultiTargetGoals 让多目标任务真正变成「每目标一份 goal」:
//  1. 先给 LLM 已拆出的逐目标 goal 打上 payload.target(供 prove_goal 做证据归属强校验);
//  2. 对没有任何 goal 覆盖的目标,用「目标：原始任务目标」补一条,避免漏目标。
//
// targets 是按根域归并后的目标（goal/规划粒度）。范围登记由调用方用用户提交的
// 原始目标完成，避免把子域授权放宽成根域。
//
// 幂等:重复调用不会重复建 goal(已覆盖的目标跳过)。
func (s *Server) expandMultiTargetGoals(t *Task, targets []string, specs []goalSpec) []goalSpec {
	if t == nil || t.Store == nil {
		return specs
	}
	targets = db.NormalizeTargets(targets)
	if len(targets) == 0 {
		return specs
	}
	// 用户建任务时给的权威目标清单已在 createGoals 按原始粒度登记范围；这里只建 goal。
	nodes, _ := t.Store.ListByKind(db.KindGoal, 10000)
	covered := map[string]bool{}
	for _, n := range nodes {
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		matched := matchDeclaredTarget(p.Text, targets)
		if matched == "" {
			continue
		}
		covered[strings.ToLower(matched)] = true
		_ = t.Store.SetNodePayloadField(n.ID, "target", matched)
	}
	rawGoal := strings.TrimSpace(t.Goal)
	origin, _ := t.Store.OriginFactID()
	for _, tg := range targets {
		if covered[strings.ToLower(tg)] {
			continue
		}
		text := tg + "：" + rawGoal
		id, err := t.Store.AddNode(db.KindGoal, map[string]any{"text": text, "target": tg}, 0, "open", "goals", nil)
		if err != nil || id == 0 {
			continue
		}
		if origin > 0 {
			_ = t.Store.Link(origin, db.RelSpawns, id)
		}
		specs = append(specs, goalSpec{Text: text})
	}
	return specs
}

// matchDeclaredTarget 返回 text 里出现的目标(多个命中时取最长,让子域 xx2.com 优先于根域 com)。
func matchDeclaredTarget(text string, targets []string) string {
	lt := strings.ToLower(text)
	best := ""
	for _, tg := range targets {
		if strings.Contains(lt, strings.ToLower(tg)) && len(tg) > len(best) {
			best = tg
		}
	}
	return best
}
