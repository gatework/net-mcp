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
