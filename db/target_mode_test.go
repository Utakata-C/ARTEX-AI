package db

import "testing"

func TestNormalizeTargetsAndMode(t *testing.T) {
	if NormalizeTargetMode("") != "single" || NormalizeTargetMode("MULTI") != "multi" || NormalizeTargetMode(" multi ") != "multi" {
		t.Fatalf("target mode normalize wrong")
	}
	got := NormalizeTargets([]string{" a.com ", "", "A.com", "b.com", "b.com", "https://c.com/path"})
	want := []string{"a.com", "b.com", "c.com"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("NormalizeTargets = %v, want %v", got, want)
	}
}

// 根域名分组:同一根域的子域收回一个目标;IP/裸域保持不变。
func TestGroupTargetsByRoot(t *testing.T) {
	got := GroupTargetsByRoot([]string{"api.a.com", "www.a.com", "b.com", "1.2.3.4", "https://c.com/x"})
	want := []string{"a.com", "b.com", "1.2.3.4", "c.com"}
	if len(got) != len(want) {
		t.Fatalf("GroupTargetsByRoot = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("GroupTargetsByRoot = %v, want %v", got, want)
		}
	}
}
