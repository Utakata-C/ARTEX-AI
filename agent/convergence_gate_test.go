package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jaykwok/artex/db"
)

// 待修改项 一/二:收敛闸门。验证:
//   1. abandoned 不触发任务完成(close_target 单独关闭不置 GoalMet);
//   2. 覆盖度低于门槛时,即使目标全 met 也不允许收尾(半途而终闸门);
//   3. close_target 的 inferred 分支走"暂停"而非收敛;
//   4. abandoned 留痕 fact(可审计)。

func convergenceRig(t *testing.T) (*ToolSet, *db.DB) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions(fmt.Sprintf("converge-%s", t.Name()), "converge gate", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tid := task.ID
	t.Cleanup(func() { _ = d.DeleteTask(tid) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner-x")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(tid)
	ts.SetMultiTarget(true)
	return ts, d
}

// 建 1 个 scope 根域 + 2 个子域资产,覆盖度未达标(0/2 tested)。
func seedScopeAssets(t *testing.T, ts *ToolSet, d *db.DB, tid int64) {
	t.Helper()
	const root = "converge-gate-test.com"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE '%converge-gate-test.com' OR root_domain='` + root + `'`)
	})
	if _, err := d.Assets().AddAgentScope(tid, "root_domain", root, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	out := callInsertAssets(t, ts, map[string]any{"assets": []any{
		map[string]any{"type": "subdomain", "domain": "a.converge-gate-test.com", "record_type": "A", "record_value": []string{"7.8.9.10"}},
		map[string]any{"type": "subdomain", "domain": "b.converge-gate-test.com", "record_type": "A", "record_value": []string{"7.8.9.11"}},
	}})
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Fatalf("seed assets errors: %v", errs)
	}
}

func TestCloseTargetAloneDoesNotCompleteTask(t *testing.T) {
	ts, _ := convergenceRig(t)
	g1, err := ts.ts.AddNode(db.KindGoal, map[string]any{"text": "a.converge-gate-test.com：后台权限", "target": "a.converge-gate-test.com"}, 5, "open", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// close_target 单独关闭一个目标,不得触发任务完成。
	msg := callFactTool(t, ts.closeTargetTool(), fmt.Sprintf(`{"goal_id":%d,"reason":"穷尽确认不可达","confidence":"observed"}`, g1))
	if strings.Contains(msg, "任务完成") || ts.GoalMet {
		t.Fatalf("单独 close_target 不应完成任务: msg=%q GoalMet=%v", msg, ts.GoalMet)
	}
	if !strings.Contains(msg, "留痕 fact") {
		t.Fatalf("close_target 应留痕 fact 供审计: %q", msg)
	}
}

func TestCloseTargetInferredIsPauseNotComplete(t *testing.T) {
	ts, _ := convergenceRig(t)
	g1, _ := ts.ts.AddNode(db.KindGoal, map[string]any{"text": "a：后台权限", "target": "a"}, 5, "open", "", nil)
	msg := callFactTool(t, ts.closeTargetTool(), fmt.Sprintf(`{"goal_id":%d,"reason":"token-drain 熔断","confidence":"inferred"}`, g1))
	if !strings.Contains(msg, "inferred") || !strings.Contains(msg, "暂停") {
		t.Fatalf("inferred close_target 应走暂停语义: %q", msg)
	}
	if ts.GoalMet {
		t.Fatal("inferred close_target 不应完成任务")
	}
}

func TestAbandonedDoesNotCountAsAllMet(t *testing.T) {
	ts, _ := convergenceRig(t)
	g1, _ := ts.ts.AddNode(db.KindGoal, map[string]any{"text": "a：后台权限", "target": "a"}, 5, "open", "", nil)
	// 目标1 met,目标2 abandoned → 不能因 abandoned 就全部完成。
	msg := callFactTool(t, ts.closeTargetTool(), fmt.Sprintf(`{"goal_id":%d,"reason":"穷尽确认不可达","confidence":"observed"}`, g1))
	_ = msg
	if ts.GoalMet {
		t.Fatal("abandoned 不参与收敛判定:单独 abandoned 后 GoalMet 应为 false")
	}
}

func TestCoverageGateBlocksCompletion(t *testing.T) {
	ts, d := convergenceRig(t)
	seedScopeAssets(t, ts, d, int64(ts.taskID))
	// 两个目标都 met。
	g1, _ := ts.ts.AddNode(db.KindGoal, map[string]any{"text": "a：后台权限", "target": "a"}, 5, "open", "", nil)
	g2, _ := ts.ts.AddNode(db.KindGoal, map[string]any{"text": "b：后台权限", "target": "b"}, 5, "open", "", nil)
	// 直接调收敛闸门:覆盖度 0/2,应被拦。
	if block := ts.convergenceBlocked(); block == "" {
		t.Fatal("覆盖度未达标时应返回收敛闸门原因")
	}
	// 通过 prove_goal 把两个目标都标 met,验证仍被闸门拦下。
	for _, g := range []int64{g1, g2} {
		fid, _ := ts.ts.AddNode(db.KindFact, map[string]any{"summary": "已确认权限", "confidence": "observed"}, 5, "confirmed", "worker", nil)
		msg := callFactTool(t, ts.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"已拿到后台权限"}`, g, fid))
		_ = msg
	}
	if ts.GoalMet {
		t.Fatal("覆盖度未达门槛时,即使全部 met 也不应触发任务完成(半途而终闸门)")
	}
}
