package server

import (
	"strings"
	"testing"
)

func TestFabricSearchByBusinessObjective(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, id := range []string{"fabric.workflow", "fabric.object.resolve", "netops.path", "netops.locate", "fabric.impact"} {
		op := sampleOperation(id, "read")
		if id == "fabric.object.resolve" {
			op.InputSchema["properties"] = map[string]any{"ip": true, "mac": true, "name": true}
		}
		entries = append(entries, catalogEntry{op: op})
	}
	index := newOperationIndex(entries)
	for _, tc := range []struct{ query, first, task, ask string }{
		{"两台服务器 192.0.2.1 和 192.0.2.2 不通", "netops.path", "", ""},
		{"两台主机为什么访问超时", "netops.path", "", "起点"},
		{"数据中心 192.0.2.1 到 192.0.2.2 访问超时", "fabric.workflow", "path", ""},
		{"数据中心 192.0.2.1 和 192.0.2.2 不通，结合防火墙和监控排查", "netops.path", "", ""},
		{"数据中心 Leaf-01 的 BGP 邻居不通", "fabric.workflow", "peers", ""},
		{"数据中心网关 192.0.2.1 不通", "fabric.workflow", "gateway", ""},
		{"机房 192.0.2.11 到 192.0.2.13 之间经过哪个网关", "fabric.workflow", "path", ""},
		{"维护完成后，全网还有告警和风险吗", "fabric.workflow", "status", ""},
		{"控制面邻居全都正常了吗", "fabric.workflow", "peers", ""},
		{"默认网关状态有异常吗", "fabric.workflow", "gateway", ""},
		{"之前的虚机挂在哪个口", "netops.locate", "", "终端"},
		{"终端 00:ab:ac:11:22:33 的接入口", "netops.locate", "", ""},
		{"南区的网络风险有哪些", "fabric.workflow", "status", ""},
		{"源端 192.0.2.1 目的端 192.0.2.2 通吗", "netops.path", "", ""},
		{"虚机 00bb-12ac-5544 的物理口", "netops.locate", "", ""},
		{"机房核对 00bb12ac5544 接入端口", "fabric.workflow", "locate", ""},
		{"重启 dc-bdr-9 会波及哪些终端", "fabric.workflow", "impact", ""},
		{"边界设备要换，影响谁", "fabric.workflow", "impact", "设备"},
		{"今晚要重启 leaf-01，可以吗", "fabric.workflow", "impact", ""},
		{"机房 leaf-01 维护前有哪些风险", "fabric.workflow", "impact", ""},
		{"机房交换机 sw09 下电检修", "fabric.workflow", "impact", ""},
		{"192.0.2.89 这台交换机送修，哪些终端依赖它", "fabric.workflow", "impact", ""},
		{"机架 TOR-77 的 LLDP 邻居有哪些", "fabric.workflow", "peers", ""},
		{"服务器 192.0.2.41 接到哪台交换机", "netops.locate", "", ""},
		{"两台虚机的报文会穿过哪些交换设备", "netops.path", "", "起点"},
		{"交换机检修影响哪些业务", "fabric.workflow", "impact", "设备"},
		{"机房 leaf-01 和 leaf-02 检修影响分析", "fabric.workflow", "impact", "多个"},
		{"查交换机上的 192.0.2.3 接在什么地方", "netops.locate", "", ""},
		{"帮我定位数据中心 192.0.2.1 的故障", "fabric.workflow", "status", ""},
		{"机房业务变更前评估 leaf-01 维护影响", "fabric.workflow", "impact", ""},
		{"跨域查 192.0.2.2 到另一端的连通性", "netops.path", "", "另一端"},
		{"数据中心这两个地址能通吗 00:00:5e:00:53:0a 和 0000.5e00.530a", "fabric.workflow", "path", "另一端"},
	} {
		result := index.search(tc.query, 3)
		if len(result.Matches) == 0 {
			t.Errorf("%s returned no match", tc.query)
			continue
		}
		first := result.Matches[0]
		if first.Operation != tc.first || tc.task != "" && !strings.HasPrefix(first.Description, "task="+tc.task+"。") ||
			!strings.Contains(result.Clarification, tc.ask) || tc.ask == "" && result.Clarification != "" {
			t.Errorf("%s: got %s %s %s", tc.query, first.Operation, first.Description, result.Clarification)
		}
		if tc.first == "netops.path" && (strings.Contains(first.Description, "policy-snapshot") || strings.Contains(result.Clarification, "引用")) {
			t.Errorf("%s: suggested an unsupported input", tc.query)
		}
	}
}

func TestFabricSearchExplicitOperationsRemainIndependent(t *testing.T) {
	t.Parallel()
	for _, q := range []string{"交换机接口频繁上下线，查看端口记录", "AC 下面的 AP 网关地址", "无线终端 00:ab:ac:11:22:33 的接入点", "执行数据中心交换机变更计划", "预览机房接线变更", "无线 AP 主备隧道", "防火墙策略放行 TCP 443 吗", "给设备申请资源并提交", "机房配置基线合规吗"} {
		if _, ids := fabricReadIntent(q); len(ids) != 0 {
			t.Errorf("%s captured by %v", q, ids)
		}
	}
}

func TestFabricMaintenanceSeparatesStateTransitions(t *testing.T) {
	t.Parallel()
	for _, query := range []string{"计划下线交换机 LEAF01", "接口频繁上下线，计划下线交换机 LEAF01"} {
		task, ids := fabricReadIntent(query)
		if task != "impact" || len(ids) == 0 || ids[0] != "fabric.workflow" {
			t.Errorf("%s: got %q, %v", query, task, ids)
		}
	}
}

func TestSwitchScopeDoesNotFallBackToFabric(t *testing.T) {
	t.Parallel()
	index := newOperationIndex([]catalogEntry{{op: sampleOperation("fabric.workflow", "read")}})
	for _, query := range []string{
		"园区交换机检修会影响哪些业务",
		"SW01 的 GE1/0/2 下线影响哪些终端",
		"SWTele 查看交换机检修影响",
		"SW02 维护会影响哪些服务器",
		"用 SWTele 查 SW-01 检修影响清单",
		"DC1-SW01 检修影响谁",
		"按交换台账查机房 SW-01 检修影响清单",
	} {
		if result := index.search(query, 3); len(result.Matches) != 0 {
			t.Errorf("%s unexpectedly matched %s", query, result.Matches[0].Operation)
		}
	}
}
