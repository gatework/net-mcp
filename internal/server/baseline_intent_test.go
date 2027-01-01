package server

import (
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestBaselineSearchIntent(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, name := range []string{"status", "waivers", "standard.show", "standard.suggest", "standard.preview", "standard.save", "policy.impact", "standard.explain", "finding.repair_preview", "report.list", "risk.compare", "compare", "finding.recheck", "device.resolve", "sources", "assess", "diagnose", "gaps", "findings", "rules", "refresh.one", "change.apply"} {
		op := operator.Operation{ID: "baseline." + name, Effect: "read"}
		switch name {
		case "standard.save":
			op.Effect = "plan"
		case "change.apply":
			op.Effect = "operator_cli"
		case "refresh.one":
			op.Effect = "collect"
		}
		entries = append(entries, catalogEntry{op: op, atomicTool: true})
	}
	idx := newOperationIndex(entries)
	for query, want := range map[string]string{
		"查看基线概览": "status", "基线哪些豁免快到期": "waivers", "查询基线当前标准": "standard.show", "基线现网共识": "standard.suggest", "把站点的 NTP 标准改成这两台服务器": "standard.preview", "确认保存标准草案": "standard.save",
		"看一下基线标准来源": "standard.explain", "基线整改评估": "finding.repair_preview",
		"新标准会放宽哪些基线要求": "policy.impact",
		"基线交接班情况":      "risk.compare", "两个班次的基线问题有何变化": "risk.compare",
		"交接基线整改的现场执行": "change.apply", "列出基线正式报告": "report.list",
		"原报告和设备新配置的差异": "compare", "时区偏差修复了吗": "finding.recheck",
		"上周与本周基线报告的区别": "risk.compare", "交接班时这条基线偏差能否结案": "finding.recheck",
		"对比上一班报告和这台设备的配置批次": "compare", "这台设备有可用的基线配置吗": "sources",
		"基线补采单台设备": "refresh.one", "离线查看基线配置快照，不要补采": "sources",
	} {
		got := idx.search(query, 3)
		if len(got.Matches) == 0 || got.Matches[0].Operation != "baseline."+want {
			t.Errorf("%s: got %v", query, got.Matches)
		}
		if want != "standard.save" && want != "change.apply" && want != "refresh.one" {
			for _, m := range got.Matches {
				if m.Effect != "read" {
					t.Errorf("non-read suggestion %s for %s", m.Operation, query)
				}
			}
		}
	}
	if idx.search("基线或无线，查其中一份报告", 1).Clarification == "" {
		t.Fatal("ambiguous source treated as certain")
	}
	if idx.search("请查一下设备", 3).Clarification == "" {
		t.Error("missing device not clarified")
	}
	partial := newOperationIndex(entries[len(entries)-1:])
	if got := partial.search("基线交接班", 3); len(got.Matches) > 0 || got.Clarification == "" {
		t.Fatalf("ungranted route: %v", got)
	}
}

func TestEvidenceSelectionPrecedesEvaluation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ q, want string }{
		{"哪些快照是该项复验的候选？", "baseline.sources"},
		{"用给出的快照复验基线问题", "baseline.finding.recheck"},
		{"清点这份快照的设备清单", "baseline.members"},
		{"回放保存的模型，确认采集时的管理状态", "baseline.model"},
		{"运行侧核对时间源", "netops.clock.check"},
		{"用已有会话核对端口认证方式", "netops.access.check"},
		{"运行侧核对配置和链路状态", "netops.port.check"},
	} {
		if got := baselineIntent(tc.q, nil); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.q, got, tc.want)
		}
	}
	if got := baselineIntent("查看无线批次的设备清单", map[string]bool{"wireless": true}); got != "" {
		t.Fatalf("overrode an explicit domain: %q", got)
	}
}

func TestBaselineTaskDirection(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, id := range []string{"baseline.standard.preview", "baseline.standard.show", "baseline.status", "baseline.findings", "baseline.finding.repair_preview", "baseline.assess", "firemon.usage", "swtele.members", "baseline.change.show"} {
		entries = append(entries, catalogEntry{op: sampleOperation(id, "read")})
	}
	for _, id := range []string{issuePlan, saveStandard, exportSurvey} {
		entries = append(entries, catalogEntry{op: sampleOperation(id, "plan")})
	}
	idx := newOperationIndex(entries)
	for q, want := range map[string]string{
		"上海站点以后使用新的两台 NTP 服务器，看看影响":   "baseline.standard.preview",
		"把上海站点不符合 NTP 标准的设备整理出来，准备整改": "baseline.findings",
		"全网目前哪些配置不符合要求？":              "baseline.status",
		"上海园区的交换机应该怎么配置？":             "baseline.standard.show",
		"上周整改的设备还有哪些没完成？":             "baseline.status",
		"把 LAB1 设备的 NTP 改成当前标准":       "baseline.finding.repair_preview",
		"我想改设备，不要改标准":                 "baseline.finding.repair_preview",
		"我想改标准，不要改设备":                 "baseline.standard.preview",
		"确认生成基线整改计划":                  issuePlan, "确认保存标准草案": saveStandard,
		"哪些整改还没验完？":          "baseline.status",
		"站点 LAB1 的基线待验明细":    "baseline.status",
		"上海以后用这两台 NTP，不要改设备": "baseline.standard.preview",
		"确认按刚才的预览生成整改计划":     issuePlan, "我确认本次试算，请保存为草案": saveStandard,
	} {
		got := idx.search(q, 3)
		if len(got.Matches) == 0 || got.Matches[0].Operation != want || got.Clarification != "" {
			t.Errorf("%s: %v", q, got)
		}
	}
	for _, q := range []string{"不要保存标准草案", "我不确认保存标准草案", "别保存基线候选，我只想预览", "请先别保存标准草案", "我还没确认保存标准草案", "我不同意保存标准草案", "不要生成整改计划，先看看风险", "可以保存标准草案吗", "等主管同意再保存标准草案", "确认一下保存标准草案的影响", "等我确认后再生成整改计划", "确认生成整改计划前，先看影响", "主管说确认生成整改计划"} {
		for _, hit := range idx.search(q, 10).Matches {
			if hit.Effect != "read" {
				t.Errorf("negative request %s suggested %s", q, hit.Operation)
			}
		}
	}
	for _, q := range []string{"展开第二项", "打开第3组", "把 LAB1 的 NTP 改成这两台服务器", "要修改标准还是整改设备？"} {
		if got := idx.search(q, 3); got.Clarification == "" || len(got.Matches) > 0 {
			t.Errorf("%s: %v", q, got)
		}
	}
}

func TestBaselineAndFabricSubjects(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, id := range []string{"baseline.assess", "baseline.finding.recheck", "fabric.workflow", "fabric.maintenance.assess", "fabric.patrol"} {
		entries = append(entries, catalogEntry{op: operator.Operation{ID: id, Effect: "read"}})
	}
	idx := newOperationIndex(entries)
	for query, want := range map[string]string{
		"离线检查交换机的 NTP 基线":     "baseline.assess",
		"前天发现的时区问题修好了吗":       "baseline.finding.recheck",
		"数据中心网关 192.0.2.1 不通": "fabric.workflow",
	} {
		got := idx.search(query, 3)
		if len(got.Matches) == 0 || got.Matches[0].Operation != want || got.Clarification != "" {
			t.Errorf("%s: expected %s, got %v, clarification %q", query, want, got.Matches, got.Clarification)
		}
	}
}
