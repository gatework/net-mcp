package server

import (
	"strings"
	"testing"

	"github.com/gatework/netops-cli/suite"
)

func TestPatrolProviderExclusions(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, op := range suite.Operations() {
		entries = append(entries, catalogEntry{op: op})
	}
	index := newOperationIndex(entries)
	names := map[string]string{"无线": "wireless", "防火墙": "firemon", "基线": "baseline", "BAM": "bam", "Fabric": "fabric", "SWTele": "swtele"}
	for include, module := range names {
		for exclude := range names {
			if include == exclude {
				continue
			}
			positive, negative := "今天只查"+include+"巡检", "不查"+exclude
			for _, query := range []string{positive + "，" + negative, negative + "，" + positive} {
				got := index.search(query, 10)
				if len(got.Matches) == 0 || got.Matches[0].Operation != module+".patrol" || got.Clarification != "" {
					first := ""
					if len(got.Matches) > 0 {
						first = got.Matches[0].Operation
					}
					t.Errorf("%q: first=%q clarification=%q", query, first, got.Clarification)
				}
				for _, hit := range got.Matches {
					if !strings.HasPrefix(hit.Operation, module+".") {
						t.Errorf("%q suggested %s", query, hit.Operation)
					}
				}
			}
		}
	}
}

func TestProviderScopeIsNotAuthorization(t *testing.T) {
	t.Parallel()
	idx := newOperationIndex([]catalogEntry{
		{op: sampleOperation("swtele.impact", "read")},
		{op: sampleOperation("fabric.workflow", "read")},
		{op: sampleOperation("firemon.patrol", "read")},
		{op: sampleOperation("baseline.rules", "read")},
		{op: sampleOperation("netops.patrol", "read")},
	})
	for _, query := range []string{
		"今天只查无线巡检，不要查防火墙",
		"今天只查基线巡检，不查无线",
		"巡检总览只看基线模块",
		"巡检总览，不查无线",
		"今天巡检，排除BAM",
		"只查无线和基线巡检",
		"只查防火墙巡检，排除无线和防火墙",
		"只复核基线两轮故障",
		"只看无线巡检，排除 WLAN",
		"只查防火墙，别查 Firemon",
		"只查无线，SW01 下线影响",
		"只查无线，Leaf01 下线影响",
	} {
		got := idx.search(query, 5)
		if len(got.Matches) != 0 || got.Clarification == "" {
			t.Errorf("%q: %v", query, got)
		}
	}
}
