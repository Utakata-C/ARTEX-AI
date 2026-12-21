package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/model"
	"github.com/jaykwok/artex/agent/chainskel"
	"github.com/jaykwok/artex/db"
	"github.com/jaykwok/artex/guard"
	"github.com/jaykwok/artex/intercept"
	"github.com/jaykwok/artex/internal/einoruntime/checkpoint"
	"github.com/jaykwok/artex/internal/einoruntime/middleware"
	"github.com/jaykwok/artex/internal/einoruntime/runner"
)

// ChatAgent is the generic, task-independent conversational runner behind the chat
// page. Any agent (built-in OR custom, by key) can be chatted with, multi-turn
// history persisted in SQLite eino_sessions.
type ChatAgent struct {
	prov             model.ToolCallingChatModel
	workDir          string
	sessions         *checkpoint.SessionStore
	cpStore          adk.CheckPointStore
	window           int
	proxyAddr        string
	proxyCACert      string
	webSearch        WebSearchOpts
	guard            *guard.Guard
	hooks            *RuntimeHooks
	nonStreamingFn   func() bool
	maxTokensFn      func() int
	supportsVisionFn func() bool
}

func NewChatAgent(prov model.ToolCallingChatModel, workDir string, sessions *checkpoint.SessionStore, window int) *ChatAgent {
	return &ChatAgent{prov: prov, workDir: workDir, sessions: sessions, window: window}
}

func (c *ChatAgent) SetHooks(h *RuntimeHooks)                 { c.hooks = h }
func (c *ChatAgent) SetCheckPointStore(s adk.CheckPointStore) { c.cpStore = s }
func (c *ChatAgent) SetNonStreaming(fn func() bool)           { c.nonStreamingFn = fn }
func (c *ChatAgent) nonStreaming() bool                       { return c.nonStreamingFn != nil && c.nonStreamingFn() }
func (c *ChatAgent) SetMaxTokens(fn func() int)               { c.maxTokensFn = fn }
func (c *ChatAgent) SetSupportsVision(fn func() bool)         { c.supportsVisionFn = fn }
func (c *ChatAgent) SupportsVision() bool                     { return c.supportsVisionFn == nil || c.supportsVisionFn() }
func (c *ChatAgent) SetProxy(addr, caCert string)             { c.proxyAddr, c.proxyCACert = addr, caCert }
func (c *ChatAgent) SetWebSearch(o WebSearchOpts)             { c.webSearch = o }
func (c *ChatAgent) SetGuard(g *guard.Guard)                  { c.guard = g }

func (c *ChatAgent) maxTokens() int {
	if c.maxTokensFn == nil {
		return 0
	}
	return c.maxTokensFn()
}

func chatWorkDirSpec(workDir string) string {
	return "\n\n**文件输出规约**：需要写文件时，一律写到工作目录 " + workDir + "（这是默认 CWD，相对路径即落在这里，也可用该绝对路径）——不要写 /tmp 或其他绝对路径。"
}

func chatSystem(ctx context.Context, agentKey, dataDir, workDir string) string {
	sys := renderSystem(ctx, agentKey, DefaultAssistantPrompt, chatVars{DataDir: dataDir, Now: nowStr()}) + chatWorkDirSpec(workDir)
	// 独立渗透 agent 与漏洞对话都会自己发请求/写文件,与 worker 同受指纹卫生红线
	// 约束;通用助手与平台操作类 agent 不直接触达目标,不追加(免得把渗透纪律塞进
	// 无关角色)。
	if agentKey == "pentest" || agentKey == "finding" {
		sys += fingerprintHygieneRule
	}
	// 判定类 agent 的反证 checklist 常驻（chains L4→verifier 层）：跳过工具调用也
	// 有判据在 system 里。retester 复用（finding/verifier 键随漏洞对话/验证子系统
	// 移植后生效,条件判断目前无副作用）。
	if agentKey == "verifier" || agentKey == "retester" || agentKey == "finding" {
		sys += "\n\n" + chainskel.VerifierChecklist("")
	}
	// 首选工具指令(如 http_request / port_scan)同样进系统提示:工具描述是"用到才
	// 看",系统提示是每轮都在,命中率不同。未接线或无首选工具时 preferredNoteFor 返回空串。
	sys += preferredNoteFor(agentKey)
	return sys
}

type chatVars struct{ DataDir, Now string }

func convOwner(sessionID string) db.EinoOwner {
	if strings.HasPrefix(sessionID, "conv-") {
		if id, err := strconv.ParseInt(strings.TrimPrefix(sessionID, "conv-"), 10, 64); err == nil && id > 0 {
			return db.EinoOwner{ConversationID: id}
		}
	}
	return db.EinoOwner{}
}

// Chat runs ONE turn of a conversation with the agent identified by agentKey,
// resuming prior history keyed by sessionID.
func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, middleware.TerminalReason, error) {
	return c.run(ctx, agentKey, sessionID, message, maxTurns, maxDuration, webSearch, "", nil, emit)
}

// Resume continues an approval-interrupted chat turn from its persisted Eino checkpoint.
func (c *ChatAgent) Resume(ctx context.Context, agentKey, sessionID, checkpointID string, resumeParams *adk.ResumeParams, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, middleware.TerminalReason, error) {
	return c.run(ctx, agentKey, sessionID, "", maxTurns, maxDuration, webSearch, checkpointID, resumeParams, emit)
}

func (c *ChatAgent) run(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, checkpointID string, resumeParams *adk.ResumeParams, emit func(db.Activity)) (string, middleware.TerminalReason, error) {
	ctx = WithSupportsVision(withCachedPolicy(attachHooks(ctx, c.hooks), agentKey), c.SupportsVision())
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}

	sessionWorkDir := filepath.Join(c.workDir, "sessions", sessionID)
	_ = os.MkdirAll(sessionWorkDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, sessionWorkDir)
	// 对话型 agent（pentest/auto/自定义）的 http_request/file_query/js_extract
	// 经 ctx work root 拿到会话目录（它们的工具实例来自共享 ToolSet，无字段）。
	ctx = WithWorkRoot(ctx, sessionWorkDir)

	outDir := filepath.Join(sessionWorkDir, "cmd-output")
	base, rc, closeBuiltin := buildBuiltinTools(ctx, sessionWorkDir, outDir, c.proxyAddr, c.proxyCACert, ws)
	defer closeBuiltin()

	ctx = WithRunInfo(ctx, RunInfo{SessionID: sessionID})
	tools, def, cleanup := AugmentTools(ctx, agentKey, base)
	defer cleanup()

	system, boundary := deferredSystem(chatSystem(ctx, agentKey, c.workDir, sessionWorkDir), def)
	owner := convOwner(sessionID)
	cpID := checkpointID
	if cpID == "" {
		cpID = "chat:" + sessionID
	}

	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	}
	var guardEval middleware.GuardEvaluator
	if c.guard != nil {
		guardEval = c.guard
	}
	tools = append(tools, withSubagentTools(ctx, agentKey, tools, c.prov, guardEval, emitWrap, c.nonStreaming(), c.maxTokens())...)

	opts := runner.Options{
		Name:            agentKey,
		Description:     "Conversational agent",
		Model:           c.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.DeferredTools,
		SkillCatalog:    def.SkillCatalog,
		SkillGatedTools: def.SkillGatedTools,
		ServerTools:     def.ServerTools,
		OnSkillInvoke:   def.OnSkillInvoke,
		OnSkillAttempt:  def.OnSkillAttempt,
		Compaction:      compactionConfig(c.window, c.prov, sessionWorkDir),
		Settlement:      wrapupSettlement(ctx, agentKey, nil, maxTurns, maxDuration),
		CheckPointStore: c.cpStore,
		CheckPointID:    cpID,
		CheckPointMeta: &checkpoint.Meta{
			Owner:      owner,
			RunnerKind: "chat",
			RunnerRef:  agentKey + ":" + sessionID,
		},
		SessionStore: c.sessions,
		SessionID:    sessionID,
		SessionOwner: owner,
		RunContext:   &rc,
		NonStreaming: c.nonStreaming(),
		MaxTokens:    c.maxTokens(),
		ResumeParams: resumeParams,
	}
	if guardEval != nil {
		opts.Guard = guardEval
	}
	ctx = attachSideCapture(ctx, &opts)
	text, reason, err := captureRun(ctx, opts, message, emitWrap)
	return text, reason, err
}
