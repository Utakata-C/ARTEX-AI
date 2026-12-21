package server

import (
	"strconv"
	"testing"

	pgdb "github.com/jaykwok/artex/db"
)

// 用户给的目标必须按原样登记范围：裸根域→root_domain（覆盖子域），子域→subdomain
// （精确），IP/CIDR 原样。多目标清单不能因为 goal 按根域归并而被放宽。
func TestEnsureTargetScopesPreservesGranularity(t *testing.T) {
	dsn, _, err := pgdb.DSN()
	if err != nil || dsn == "" {
		t.Skip("ARTEX_PG_DSN 未配置，跳过 DB 集成测试")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("scope granularity", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { m.pg.DeleteTask(tid) })

	s := &Server{m: m}
	s.ensureTargetScopes(tid, []string{
		"example.com",
		"api.example.com",
		"1.2.3.4",
		"10.0.0.0/24",
	}, "manual", "user targets")

	rows, err := m.Assets().ListTaskScope(tid)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		got[r.Kind+"|"+r.Domain+r.Net] = true
	}
	for _, want := range []string{
		"root_domain|example.com",
		"subdomain|api.example.com",
		"ip|1.2.3.4/32",
		"cidr|10.0.0.0/24",
	} {
		if !got[want] {
			t.Fatalf("缺少范围 %s，实际=%v", want, got)
		}
	}
}

// 搜索引擎/FOFA 场景：set_targets 后必须把目标登记为测试范围；置信度 <0.70 直接拒绝。
func TestDeclareTargetsRegistersScopeAndEnforcesConfidence(t *testing.T) {
	dsn, _, err := pgdb.DSN()
	if err != nil || dsn == "" {
		t.Skip("ARTEX_PG_DSN 未配置，跳过 DB 集成测试")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTaskWithOptions("search discovery", "find and test assets", pgdb.TaskCreateOptions{TargetMode: "multi"})
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { m.pg.DeleteTask(tid) })
	s := &Server{m: m}

	if _, err := s.declareTargets(tid, []string{"low.example.net"}, 0.5, "weak signal"); err == nil {
		t.Fatal("confidence=0.50 应被拒绝")
	}
	rows, err := m.Assets().ListTaskScope(tid)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Domain == "low.example.net" {
			t.Fatal("被拒绝的目标不应登记范围")
		}
	}

	if _, err := s.declareTargets(tid, []string{"found1.example.com", "found2.example.com", "9.9.9.9"}, 0.9, "search evidence"); err != nil {
		t.Fatal(err)
	}
	rows, err = m.Assets().ListTaskScope(tid)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		got[r.Kind+"|"+r.Domain+r.Net] = true
	}
	for _, want := range []string{"root_domain|example.com", "ip|9.9.9.9/32"} {
		if !got[want] {
			t.Fatalf("set_targets 后缺少范围 %s，实际=%v", want, got)
		}
	}
}
