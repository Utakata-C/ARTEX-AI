package agent

// 任务/会话工作目录的上下文载体。
//
// 为什么需要它:同一批工具实例既服务 worker(有 ToolSet.httpWorkDir),也服务对话型
// agent(pentest/auto/自定义)——后者的工具实例来自服务器级共享 ToolSet,没有工作
// 目录字段。若只依赖 ToolSet 字段,file_query / http_request(save_body) 在这些 agent
// 上会报"没有工作目录"而完全不可用。
//
// 因此在每次运行开始时把工作目录挂到 ctx 上,工具优先读 ctx、再回落 ToolSet。

import "context"

type workRootKey struct{}

// WithWorkRoot 把本次运行的工作目录挂到 ctx(chat 会话用 sessions/<id>/)。
func WithWorkRoot(ctx context.Context, dir string) context.Context {
	if dir == "" {
		return ctx
	}
	return context.WithValue(ctx, workRootKey{}, dir)
}

// workRootFrom 取 ctx 上的工作目录;没有则返回空串。
func workRootFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(workRootKey{}).(string); ok {
		return v
	}
	return ""
}
