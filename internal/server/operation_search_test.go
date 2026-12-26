package server

import "testing"

func TestEvidenceSearchIntent(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, module := range []string{"fabric", "wireless"} {
		for _, action := range []string{"collections", "members", "model", "refresh"} {
			effect := "read"
			if action == "refresh" {
				effect = "collect"
			}
			entries = append(entries, catalogEntry{op: sampleOperation(module+"."+action, effect)})
		}
	}
	idx := newOperationIndex(entries)
	if got := idx.search("历史批次", 1); got.Clarification == "" || len(got.Matches) != 1 {
		t.Fatal("a display limit must not resolve a source tie")
	}
	for _, query := range []string{"只看历史采集批次", "不要采集，查看批次成员", "固定批次，离线查看观测表"} {
		got := idx.search(query, 10)
		if len(got.Matches) == 0 {
			t.Fatal("missing historical matches")
		}
		for _, hit := range got.Matches {
			if hit.Effect != "read" {
				t.Fatal("suggested online operation", hit.Operation)
			}
		}
	}
	for _, query := range []string{"fabric.refresh", "fabric_refresh", "fabric 刷新离线设备"} {
		got := idx.search(query, 3)
		if len(got.Matches) == 0 || got.Matches[0].Operation != "fabric.refresh" {
			t.Fatal("lost explicit refresh", query, got.Matches)
		}
	}
}
