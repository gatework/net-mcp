package server

import (
	"bytes"
	"encoding/json"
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
		"collection.resolve": "推荐无线采集批次",
		"controller.list":    "无线控制器清单",
		"ap.peers":           "无线 AP 主备隧道",
		"radio.list":         "无线射频列表",
		"client.list":        "弱信号终端",
		"client.diagnose":    "固定批次无线终端诊断",
		"risk.compare":       "无线风险对比",
		"risk.summary":       "无线风险汇总",
		"risk.list":          "无线风险列表",
		"assessment.list":    "无线巡检批次",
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
		{"查询无线AP主备隧道", "wireless.ap.peers"},
		{"无线可用批次选择", "wireless.collection.resolve"},
		{"无线风险汇总", "wireless.risk.summary"},
		{"无线 AP 排障该用哪个采集批次", "wireless.collection.resolve"},
		{"推荐无线可用批次", "wireless.collection.resolve"},
		{"AP 排障用哪个批次", "wireless.collection.resolve"},
		{"无线按 AC 管理 IP 查控制器", "wireless.controller.list"},
		{"按 AC 管理地址查控制器", "wireless.controller.list"},
		{"无线按 AP 编号查接入点", "wireless.ap.list"},
		{"无线按 AP IP 查接入点", "wireless.ap.list"},
		{"查 AP 编号 3", "wireless.ap.list"},
		{"AP IP 198.51.100.21", "wireless.ap.list"},
		{"无线 AP 主备隧道是否配对", "wireless.ap.peers"},
		{"AP 主备对端", "wireless.ap.peers"},
		{"AP 双隧道", "wireless.ap.peers"},
		{"全网 AP 主备汇总", "wireless.redundancy"},
		{"无线 AP 冗余概览", "wireless.redundancy"},
		{"无线 AC 采集覆盖率", "wireless.coverage"},
		{"无线哪些控制器缺采过期", "wireless.coverage"},
		{"无线 AP 双主冲突", "wireless.ap.peers"},
		{"查无线控制器上的 IP 冲突记录", "wireless.conflicts"},
		{"无线终端同一 IP 被多台同时占用", "wireless.conflicts"},
		{"无线巡检风险汇总", "wireless.risk.summary"},
		{"无线待核实风险明细", "wireless.risk.list"},
		{"无线已确认风险列表", "wireless.risk.list"},
		{"无线复验是否已恢复", "wireless.risk.compare"},
		{"无线固定批次按 MAC IP 精确筛选终端", "wireless.model"},
		{"固定批次离线查询无线射频最小实测利用率", "wireless.model"},
		{"不要联网，用固定批次看无线 AP 详情", "wireless.ap.get"},
		{"不要采集，查看无线最新观测维度来源与缺测", "wireless.current"},
		{"固定批次查看无线认证会话", "wireless.auth.sessions"},
		{"固定批次查无线风险对比", "wireless.risk.compare"},
		{"在线补采无线客户端维度", "wireless.refresh"},
		{"在线补采无线射频", "wireless.refresh"},
		{"固定批次无线 AP 射频忙不忙", "wireless.radio.list"},
		{"固定批次无线 AP 射频噪声", "wireless.radio.list"},
		{"固定批次查无线 AP 信道拥塞", "wireless.radio.list"},
		{"固定批次无线 AP 射频干扰排查", "wireless.radio.list"},
		{"无线 AP 射频干扰排查", "wireless.rf"},
		{"无线信道拥塞", "wireless.rf"},
		{"无线 AP 射频忙不忙", "wireless.rf"},
		{"不要联网，无线 AP 有没有同频干扰", "wireless.rf"},
		{"无线 AP 对账，哪些已登记未上线", "wireless.ap.check"},
		{"固定批次核对无线 AP 配置和运行清单差异", "wireless.ap.check"},
		{"无线 AP 部署核对，分组不一致或型号不符", "wireless.ap.check"},
		{"固定批次查无线已配置AP清单", "wireless.config.aps"},
		{"无线AP配置发现 分组归属", "wireless.config.aps"},
		{"固定批次找无线AP配置清单", "wireless.config.aps"},
		{"固定批次看 AP 射频的实际频宽和设定是否相同", "wireless.radio.check"},
		{"无线服务模板配置清单", "wireless.config.services"},
		{"这台无线控制器有哪些服务模板", "wireless.config.services"},
		{"离线看无线认证链 RADIUS 配置完整性", "wireless.config.services"},
		{"无线 AP 射频配置与运行核对", "wireless.radio.check"},
		{"无线信道漂移 带宽不一致", "wireless.radio.check"},
		{"核对无线 BSSID 广播不一致", "wireless.service.check"},
		{"无线服务模板核对 实际广播 VLAN 偏差", "wireless.service.check"},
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

func TestWirelessCoverageReadIntent(t *testing.T) {
	t.Parallel()
	for _, q := range []string{"无线 AC 采集覆盖率", "无线 采集 覆盖", "无线最近采集时间", "无线缺采"} {
		if offline, online := evidenceSourceIntent(q, true); !offline || online {
			t.Errorf("not an offline read: %s", q)
		}
		if offline, online := evidenceSourceIntent(q+"，补采缺失数据", true); offline || !online {
			t.Errorf("lost explicit collection: %s", q)
		}
	}
}

func TestInventorySearchKeepsControllerScope(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, op := range suite.Operations() {
		entries = append(entries, catalogEntry{op: op})
	}
	idx := newOperationIndex(entries)
	for _, tc := range []struct{ query, want string }{
		{"资产登记中管理地址对应的设备", "netops.inventory.list"},
		{"列出设备清单里的管理地址", "netops.inventory.list"},
		{"列出无线控制器的管理地址", "wireless.controller.list"},
		{"用 AC 管理地址找设备", "wireless.controller.list"},
	} {
		result := idx.search(tc.query, 1)
		if len(result.Matches) != 1 || result.Matches[0].Operation != tc.want {
			t.Errorf("%q: expected %s as first result", tc.query, tc.want)
		}
	}
}

func TestWirelessRFSearchRespectsProjectedCatalog(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, name := range []string{"config.aps", "radio.check", "ap.check", "radio.list"} {
		entries = append(entries, catalogEntry{op: sampleOperation("wireless."+name, "read")})
	}
	for _, n := range []int{len(entries), len(entries) - 1} {
		idx := newOperationIndex(entries[:n])
		for _, q := range []string{"无线 AP 射频忙不忙", "固定批次查无线 AP 射频干扰", "无线信道拥塞"} {
			hits := idx.search(q, 10).Matches
			if n == len(entries) && (len(hits) == 0 || hits[0].Operation != "wireless.radio.list") {
				t.Errorf("%q did not select available radio measurements", q)
			}
			for _, hit := range hits {
				if _, ok := idx.byID[hit.Operation]; !ok {
					t.Errorf("%q suggested an unavailable operation %q", q, hit.Operation)
				}
			}
		}
	}
}

func TestWirelessDeviceReadRoutesInSuite(t *testing.T) {
	t.Parallel()
	var all []catalogEntry
	for _, op := range suite.Operations() {
		all = append(all, catalogEntry{op: op})
	}
	for name, entries := range map[string][]catalogEntry{"suite": all, "device": wirelessDeviceReads()} {
		idx := newOperationIndex(entries)
		for _, tc := range []struct{ query, want string }{
			{"无线控制器还剩多少 AP 许可", "wireless.controller.get"},
			{"AC 容量和剩余许可证", "wireless.controller.get"},
			{"无线 AP 配置与运行差异", "wireless.ap.check"},
			{"无线射频信道配置与运行差异", "wireless.radio.check"},
			{"无线 BSSID 广播与配置不一致", "wireless.service.check"},
			{"无线弱信号终端名单", "wireless.client.list"},
			{"无线终端 RSSI 过低", "wireless.client.list"},
			{"无线 802.1X 认证会话及授权 VLAN", "wireless.auth.sessions"},
			{"无线 MAC 认证会话记录", "wireless.auth.sessions"},
		} {
			r := idx.search(tc.query, 10)
			if len(r.Matches) == 0 {
				t.Errorf("%s: no route for %q", name, tc.query)
				continue
			}
			if got := r.Matches[0].Operation; got != tc.want || r.Clarification != "" {
				t.Errorf("%s: %q got %q, clarification %q, want %q", name, tc.query, got, r.Clarification, tc.want)
			}
			for _, hit := range r.Matches {
				if hit.Effect != "read" || name == "device" && hit.Permission != "read" {
					t.Errorf("%s: %q: unexpected route %s (%s)", name, tc.query, hit.Operation, hit.Effect)
				}
			}
		}
	}
}

// Only an exact lookup should pay for the MCP result schema. Exercise the
// serialized contract so a renamed JSON field also fails the test.
func TestExactSearchWireContract(t *testing.T) {
	t.Parallel()
	op := sampleOperation("wireless.client", "read")
	op.OutputSchema["$defs"] = map[string]any{"row": map[string]any{"type": "object"}}
	idx := newOperationIndex([]catalogEntry{{op: op}})
	for _, q := range []string{"wireless.client", "wireless_client", "无线"} {
		r := idx.search(q, 3)
		if len(r.Matches) != 1 {
			t.Fatal(q, r.Matches)
		}
		raw, err := json.Marshal(r.Matches[0])
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		for key, want := range map[string]any{"output_schema": op.OutputSchema, "wire_output_schema": wireSchema(op.OutputSchema)} {
			if q == "无线" {
				if fields[key] != nil {
					t.Errorf("suggestion included %s", key)
				}
				continue
			}
			b, err := json.Marshal(want)
			if err != nil || !bytes.Equal(b, fields[key]) {
				t.Errorf("%s: missing or incomplete %s", q, key)
			}
		}
	}
	if r := idx.search("wireless.change.apply", 3); len(r.Matches) != 0 {
		t.Fatal("unavailable target returned")
	}
}

func TestExplicitMissingContext(t *testing.T) {
	t.Parallel()
	idx := newOperationIndex([]catalogEntry{{op: sampleOperation("bam.ip", "read")}})
	for _, q := range []string{"IP 地址还未提供，查一查归属", "查一下那个 IP，地址我没说", "帮我查看 IP 记录，先确认范围", "核查 IP 变更，还没告诉你哪个系统", "核实地址，还没有设备名称和工单号"} {
		if idx.search(q, 1).Clarification == "" {
			t.Errorf("missing clarification for %q", q)
		}
	}
	for _, q := range []string{"IP 管理系统里还没有登记的设备有哪些", "IP 归属是否已确认", "IP 记录未提供时间，报告缺口即可", "IP 采集设备没有提供序列号", "查一下这个 IP 地址的登记记录，192.0.2.1"} {
		if idx.search(q, 1).Clarification != "" {
			t.Errorf("unnecessary clarification for %q", q)
		}
	}
}

func TestErrorInventoryAndUplinkSearch(t *testing.T) {
	t.Parallel()
	ops := suite.Operations()
	entries := make([]catalogEntry, len(ops))
	for i, op := range ops {
		entries[i] = catalogEntry{op: op}
	}
	idx := newOperationIndex(entries)
	for _, tc := range []struct{ query, want string }{
		{"交换台账里哪些端口有 CRC 收发错误", "swtele.errors"},
		{"查上联口质量，两批次 CRC 与输入错误增量", "netops.uplink.check"},
	} {
		result := idx.search(tc.query, 3)
		if len(result.Matches) == 0 || result.Matches[0].Operation != tc.want || result.Clarification != "" {
			t.Errorf("%s: expected %s without clarification, got %v", tc.query, tc.want, result)
		}
	}
}

func TestPatrolAndTargetedSearch(t *testing.T) {
	t.Parallel()
	ops := suite.Operations()
	entries := make([]catalogEntry, len(ops))
	for i, op := range ops {
		entries[i] = catalogEntry{op: op}
	}
	idx := newOperationIndex(entries)
	for _, tc := range []struct{ query, want string }{
		{"防火墙访问策略匹配", "firemon.search"},
		{"防火墙策略放行 UDP 53 吗", "firemon.search"},
		{"防火墙允许 TCP 443 访问吗", "firemon.search"},
		{"防火墙巡检", "firemon.patrol"},
		{"防火墙关键流日常巡检", "firemon.patrol"},
		{"Firemon 关注清单", "firemon.patrol"},
		{"交接班全局巡检优先级", "netops.patrol"},
		{"跨系统汇总各站点异常", "netops.check"},
		{"跨系统核对 192.0.2.10 到 192.0.2.22 的路径", "netops.path"},
		{"Fabric 日常巡检", "fabric.patrol"},
		{"无线日常巡检", "wireless.patrol"},
		{"无线接班待核实", "wireless.patrol"},
		{"DNS 日常巡检", "bam.patrol"},
		{"基线日常巡检", "baseline.patrol"},
		{"交换机日常巡检", "swtele.patrol"},
	} {
		got := idx.search(tc.query, 3)
		var ids []string
		for _, h := range got.Matches {
			ids = append(ids, h.Operation)
		}
		if len(ids) == 0 || ids[0] != tc.want || got.Clarification != "" {
			t.Errorf("%q: got %v, clarification %q, want %q", tc.query, ids, got.Clarification, tc.want)
		}
	}
}

func TestCrossDomainAssessmentDiscovery(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, id := range []string{"netops.check", "netops.locate", "netops.path", "baseline.check", "wireless.risk.summary", "swtele.situation"} {
		entries = append(entries, catalogEntry{op: sampleOperation(id, "read")})
	}
	idx := newOperationIndex(entries)
	for _, query := range []string{"跨系统检查有哪些异常", "跨模块巡检异常汇总"} {
		got := idx.search(query, 3)
		if got.Clarification != "" || len(got.Matches) == 0 || got.Matches[0].Operation != "netops.check" {
			t.Errorf("assessment query %q: %v", query, got)
		}
	}
}
