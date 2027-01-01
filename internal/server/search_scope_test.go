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

func TestScopedReadIntents(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, op := range suite.Operations() {
		entries = append(entries, catalogEntry{op: op})
	}
	idx := newOperationIndex(entries)
	hidden := newOperationIndex([]catalogEntry{
		{op: sampleOperation("fabric.template", "read")},
		{op: sampleOperation("baseline.check", "read")},
		{op: sampleOperation("bam.ip", "read")},
		{op: sampleOperation("netops.locate", "read")},
		{op: sampleOperation("netops.path", "read")},
		{op: sampleOperation("swtele.patrol", "read")},
		{op: sampleOperation("swtele.locate", "collect")},
	})
	for _, tc := range []struct{ query, want string }{
		{"交换机 SW02 端口 GE1/0/1 不通", "swtele.diagnose"},
		{"交换机 192.0.2.2 的 Eth1/7 丢包", "swtele.diagnose"},
		{"只查交换机，终端 192.0.2.4 丢包", "swtele.diagnose"},
		{"只看交换台账，192.0.2.1 接在哪", "swtele.locate"},
		{"交换遥测中 0000.5e00.5301 的接入口", "swtele.locate"},
		{"只看交换台账，192.0.2.1 到 192.0.2.2 之间的路径", "swtele.path"},
		{"Fabric 接线模板列表", "fabric.template.list"},
		{"列举机房可用的布线模板", "fabric.template.list"},
		{"有哪些基线检查专项", "baseline.checks"},
		{"配置合规的检查类别清单", "baseline.checks"},
		{"IPAM 网段列表", "bam.ipam.network.list"},
		{"列出 BlueCat 里已有的子网", "bam.ipam.network.list"},
	} {
		got := idx.search(tc.query, 3)
		if len(got.Matches) != 1 || got.Matches[0].Operation != tc.want || got.Matches[0].Effect != "read" || got.Clarification != "" {
			t.Errorf("%s: %v", tc.query, got)
		}
		if other := hidden.search(tc.query, 3); len(other.Matches) > 0 {
			t.Errorf("substitution for unavailable %s: %s", tc.query, other.Matches[0].Operation)
		}
	}
	for _, q := range []string{
		"给交换机生成布线模板列表", "无线服务模板清单", "基线检查主题哪些缺证", "列出 DNS 网络区域",
		"IPAM 刷新网段清单", "IPAM 列出 192.0.2.1 所在的网络", "防火墙和 IPAM 的网段列表",
	} {
		if id := listReadIntent(strings.ToLower(q)); id != "" {
			t.Errorf("unexpected catalog for %s: %s", q, id)
		}
	}
}
