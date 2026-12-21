package agent

// timebudget.go 是时间预算块(从 INNA agent/signals.go 摘出「时间预算与战役阶段」段)。
//
// signals.go 的其余部分(system 信号/family 信号)属于信号子系统,未移植;这里只带
// RenderTimeBudget + Phase/PhaseForPct:把任务 deadline 的消耗百分比与战役阶段
// (开局/攻坚/收尾/收官)作为决策输入注入 planner/worker 的提示。只给信息不给命令。

import (
	"fmt"
	"strings"
	"time"
)

// Phase 描述任务进度所处阶段。按**总预算百分比**划分，不按绝对分钟——
// artex 的任务可能几小时也可能几天，硬编码分钟数会完全错位。
type Phase struct {
	Key   string // 稳定标识：opening/attacking/closing/endgame
	Label string // 人读标签
	Hint  string // 本阶段的策略提示
}

// PhaseForPct 按已用百分比返回阶段。阈值刻意留了宽敞的中间段：
// attacking 覆盖 25%~70%，因为绝大多数有效工作都在这里，过早收缩会扼杀探索。
func PhaseForPct(pct float64) Phase {
	switch {
	case pct < 25:
		return Phase{Key: "opening", Label: "开局",
			Hint: "铺开攻击面、易点优先，让 2-3 条机理不同的路线并行铺开；此时不要过早深挖单一方向。"}
	case pct < 70:
		return Phase{Key: "attacking", Label: "攻坚",
			Hint: "把已有路线往深打穿，优先验证已识别的可疑点；新方向只在确有本质不同的攻击面时才开。"}
	case pct < 90:
		return Phase{Key: "closing", Label: "收尾",
			Hint: "减少开新方向，优先把已有发现验证到可复现、确保成果落库；回头收割早期跳过的低优先级切入点。"}
	default:
		return Phase{Key: "endgame", Label: "收官",
			Hint: "停止开新方向。专职对账：确认所有已确认成果都已落库、目标判定不漏，准备收束。"}
	}
}

// RenderTimeBudget 生成注入 planner/worker 提示的时间预算块。
// 无 deadline（tc.DeadlineUnix<=0）时返回空串——不改任何现有行为。
//
// 只给信息，不给命令：百分比与阶段提示都是**决策输入**，采不采纳由模型判断。
func RenderTimeBudget(tc TaskClock, now time.Time) string {
	if tc.DeadlineUnix <= 0 {
		return ""
	}
	remain := time.Until(time.Unix(tc.DeadlineUnix, 0))
	if remain < 0 {
		remain = 0
	}
	var b strings.Builder
	b.WriteString("\n\n【时间预算】")
	remainingMin := int(remain.Minutes())
	if tc.StartUnix > 0 && tc.DeadlineUnix > tc.StartUnix {
		total := time.Duration(tc.DeadlineUnix-tc.StartUnix) * time.Second
		used := total - remain
		if used < 0 {
			used = 0
		}
		pct := float64(used) / float64(total) * 100
		ph := PhaseForPct(pct)
		fmt.Fprintf(&b, "总时长约 %d 分钟，已用约 %d 分钟（%.0f%%），剩余约 %d 分钟。",
			int(total.Minutes()), int(used.Minutes()), pct, remainingMin)
		fmt.Fprintf(&b, "\n当前阶段：**%s**（按总预算百分比判定）。%s", ph.Label, ph.Hint)
	} else {
		fmt.Fprintf(&b, "剩余约 %d 分钟（任务总时长未知，无法判定阶段）。", remainingMin)
	}
	b.WriteString("\n这是决策输入，不是指令：时间紧时优先做高确定性收益的事（验证已有发现、收割残值），而不是开新方向。")
	return b.String()
}
