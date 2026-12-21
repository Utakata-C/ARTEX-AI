package agent

import (
	"context"
	"strings"
	"testing"

	einotool "github.com/cloudwego/eino/components/tool"
	"github.com/jaykwok/artex/db"
)

// set_targets 是「侦察确定目标集」的唯一入口：归属置信度 <0.70 必须被拒绝，
// 未提供时按最低阈值 0.70 处理，不得默认放行任意候选。
func TestSetTargetsConfidenceGate(t *testing.T) {
	tsx := &ToolSet{multiTarget: true, ts: &db.ExplorationStore{}}
	var gotConf float64
	var gotReason string
	calls := 0
	tsx.SetDeclareTargets(func(raw []string, confidence float64, reason string) (int, error) {
		calls++
		gotConf, gotReason = confidence, reason
		return len(raw), nil
	})
	tool := tsx.setTargetsTool().(einotool.InvokableTool)
	run := func(input string) string {
		out, err := tool.InvokableRun(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	if out := run(`{"targets":["a.example.com"],"confidence":0.5}`); !strings.Contains(out, "0.50 < 0.70") {
		t.Fatalf("confidence=0.50 应被拒绝: %q", out)
	}
	if calls != 0 {
		t.Fatal("被拒绝的声明不应调用后端")
	}

	out := run(`{"targets":["a.example.com"],"reason":"根域归属"} `)
	if !strings.Contains(out, "补充建立") {
		t.Fatalf("未提供 confidence 应按 0.70 放行: %q", out)
	}
	if calls != 1 || gotConf != 0.70 || gotReason != "根域归属" {
		t.Fatalf("后端收到 conf=%.2f reason=%q calls=%d, want 0.70/根域归属/1", gotConf, gotReason, calls)
	}

	out = run(`{"targets":["a.example.com"],"confidence":0.9}`)
	if !strings.Contains(out, "补充建立") {
		t.Fatalf("confidence=0.90 应放行: %q", out)
	}
	if calls != 2 || gotConf != 0.90 {
		t.Fatalf("后端收到 conf=%.2f calls=%d, want 0.90/2", gotConf, calls)
	}
}
