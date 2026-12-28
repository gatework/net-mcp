package server

import (
	"testing"

	"github.com/gatework/netops-cli/suite"
)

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

func TestWirelessEvidenceSearchIntent(t *testing.T) {
	t.Parallel()
	terms := map[string]string{
		"controller.list": "无线控制器清单",
		"radio.list":      "无线射频列表",
		"client.list":     "弱信号终端",
		"client.diagnose": "固定批次无线终端诊断",
		"risk.compare":    "无线风险对比",
		"risk.list":       "无线风险列表",
		"assessment.list": "无线巡检批次",
	}
	var entries []catalogEntry
	for action := range terms {
		entries = append(entries, catalogEntry{op: sampleOperation("wireless."+action, "read")})
	}
	entries = append(entries, catalogEntry{op: sampleOperation("wireless.refresh", "collect")})
	idx := newOperationIndex(entries)
	for action, query := range terms {
		hits := idx.search(query, 1).Matches
		if len(hits) != 1 || hits[0].Operation != "wireless."+action {
			t.Errorf("%q expected %s, got %v", query, action, hits)
		}
	}
}

// Test the real catalog. A table filter, an object read and a refresh can
// share most of their vocabulary while accepting different arguments.
func TestWirelessEvidenceRoutesInSuite(t *testing.T) {
	t.Parallel()
	ops := suite.Operations()
	entries := make([]catalogEntry, len(ops))
	for i, op := range ops {
		entries[i] = catalogEntry{op: op}
	}
	idx := newOperationIndex(entries)
	for _, tc := range []struct{ query, want string }{
		{"无线固定批次按 MAC IP 精确筛选终端", "wireless.model"},
		{"固定批次离线查询无线射频最小实测利用率", "wireless.model"},
		{"不要联网，用固定批次看无线 AP 详情", "wireless.ap.get"},
		{"不要采集，查看无线最新观测维度来源与缺测", "wireless.current"},
		{"固定批次查看无线认证会话", "wireless.auth.sessions"},
		{"固定批次查无线风险对比", "wireless.risk.compare"},
		{"在线补采无线客户端维度", "wireless.refresh"},
	} {
		got := idx.search(tc.query, 10)
		if len(got.Matches) == 0 || got.Matches[0].Operation != tc.want || got.Clarification != "" {
			var top string
			if len(got.Matches) > 0 {
				top = got.Matches[0].Operation
			}
			t.Errorf("%q: top %q, clarification %q, want %q", tc.query, top, got.Clarification, tc.want)
		}
		if tc.want == "wireless.refresh" {
			continue
		}
		for _, hit := range got.Matches {
			if hit.Effect != "read" {
				t.Errorf("%q: unexpected %s for %s", tc.query, hit.Effect, hit.Operation)
			}
		}
	}
}
