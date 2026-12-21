package agent

// 首选工具指令的系统提示词通道(2026-11)。
//
// 背景:prefer 标记的指令原先只追加在 Bash 工具描述尾部。task 5 实测模型在"决定怎么
// 下载这个 JSON"时并没重读工具描述,直接写了 curl。工具描述是"用到才看",系统提示是
// "每轮都在"——同一个约束放两个地方,命中率明显不同。
//
// server 在 wireTools 里接线(它才有 DB 访问权);未接线或无首选工具时返回空串。

// PreferredToolsNote 返回该 agent 的首选工具指令(含前导空行),由 server 注入。
var PreferredToolsNote func(agentKey string) string

// preferredNoteFor 安全调用上面的钩子。
func preferredNoteFor(agentKey string) string {
	if PreferredToolsNote == nil {
		return ""
	}
	return PreferredToolsNote(agentKey)
}
