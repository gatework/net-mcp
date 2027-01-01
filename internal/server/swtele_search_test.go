package server

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/operator"
	swtele "github.com/gatework/swtele/operator"
)

func TestSwitchReadRouting(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, op := range suite.Operations() {
		entries = append(entries, catalogEntry{op: op})
	}
	idx := newOperationIndex(entries)
	for _, tc := range []struct {
		q, want              string
		clarify, maintenance bool
	}{
		{"明天检修 SW01 的 GE1/0/1 会影响哪些下游", "impact", false, true},
		{"SW01 的 Po1 整组检修", "impact", false, true},
		{"SW01 拔一根会怎么样", "impact", true, true},
		{"核心交换机下电会影响什么", "impact", true, true},
		{"SW01 检修这个聚合口", "impact", true, true},
		{"SW01 下联故障波及哪些设备", "impact", false, false},
		{"SW01 的上游是哪台", "dependencies", false, false},
		{"SW01 聚合口还剩几条链路", "redundancy", false, false},
		{"SW01 Po1 单个成员故障影响哪些设备", "impact", false, false},
		{"SW01 Po1 逐个成员状态", "port", false, false},
		{"SW01 Po1 当前备链路有几条", "redundancy", false, false},
		{"园区网的交换拓扑", "topology", false, false},
		{"不要采集，查看 SW01 的现有拓扑", "topology", false, false},
		{"检修 SW01 前先预览补采范围", "collect.preview", false, false},
		{"检修 Eth-Trunk5 哪些终端会受影响", "impact", true, true},
		{"SW01 GE1/0/2 端口状态", "port", false, false},
		{"交换网络态势", "situation", false, false},
		{"交换机值班交接", "triage", false, false},
		{"交换机终端丢包", "diagnose", true, false},
		{"交换机故障复核，业务恢复了吗", "review", false, false},
		{"SW01 接口配置漂移", "drift", false, false},
		{"两个园区都有 SW01，维护影响如何", "impact", true, true},
	} {
		t.Run(tc.q, func(t *testing.T) {
			t.Parallel()
			got := idx.search(tc.q, 3)
			if len(got.Matches) != 1 || got.Matches[0].Operation != "swtele."+tc.want || got.Matches[0].Effect != "read" || (got.Clarification != "") != tc.clarify || tc.maintenance && !strings.Contains(got.Matches[0].Description, "maintenance=true") {
				t.Fatalf("result %v", got)
			}
		})
	}
	for _, q := range []string{"无线值班交接", "终端丢包", "交换机终端丢包，跨域查询路径", "数据中心交换机下电影响哪些设备", "维护 DC1-LEF01，按布线和交换拓扑看影响", "SW01 端口认证状态", "核对交换机单端口的配置和实测管理状态，为什么链路断开", "需要实时采集交换机拓扑", "修改 SW01 拓扑"} {
		if _, ok := idx.routeSwitch(strings.ToLower(q)); ok {
			t.Errorf("intercepted %s", q)
		}
	}
	hidden := newOperationIndex([]catalogEntry{{op: sampleOperation("fabric.impact", "read")}})
	if got := hidden.search("SW01 维护会影响谁", 3); len(got.Matches) != 0 || got.Clarification != "" {
		t.Fatal("unavailable operation substituted", got)
	}
}

func switchPolicy(t *testing.T) (string, *security.Policy) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(`environment: lab
actors:
  local: [{role: admin, modules: [swtele], scope: [site=west]}]
  viewer: [{role: viewer, modules: [swtele]}]
  duty: [{role: admin, modules: [swtele]}]
`), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, policy
}

func TestSwitchReadAuthority(t *testing.T) {
	t.Parallel()
	_, policy := switchPolicy(t)
	want := map[string]string{switchReview: "read", "swtele.situation": "read", "swtele.impact": "read", "swtele.redundancy": "read", "swtele.collect.preview": "read", "swtele.device.detail": "sensitive_read"}
	for _, op := range swtele.OperationsForEnvironment("lab", t.TempDir()) {
		permission, ok := want[op.ID]
		if !ok {
			continue
		}
		delete(want, op.ID)
		p, scope := op.ManagedAccess()
		if p != permission || scope != "environment" || op.Effect != "read" {
			t.Errorf("unexpected %s: %s %s %s", op.ID, op.Effect, p, scope)
		}
		m := Managed{module: "swtele", ceiling: map[string]bool{"read": true, "sensitive_read": true}, access: map[string]access{op.ID: {Permission: p, Scope: scope}}}
		for _, actor := range []string{"local", "viewer", "duty"} {
			who := Identity{Policy: policy, Token: security.Token{Actor: actor, Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
			if m.visible(who, op) != (actor == "duty" || actor == "viewer" && permission == "read") {
				t.Errorf("wrong scope for %s and %s", actor, op.ID)
			}
		}
	}
	if len(want) != 0 {
		t.Fatal("missing switch descriptors", want)
	}
}

func TestSwitchManagedSensitiveRead(t *testing.T) {
	t.Parallel()
	path, policy := switchPolicy(t)
	store, err := security.Open(t.Context(), filepath.Join(t.TempDir(), "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	doc := map[string]any{"schema": "swtele.device.detail.v1", "status": "ok", "result": "PRIVATE", "evidence": []any{}, "issues": []any{}, "next_actions": []any{}}
	native := resultFixture("swtele.device.detail", operator.ResultSchema(), doc).WithSensitiveRead()
	ops := operator.DeclareAccess([]operator.Operation{native}, []operator.AccessGroup{
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "device.detail"},
	})
	m, err := NewManaged("swtele", "test", "", path, ops, map[string]bool{"read": true, "sensitive_read": true}, store, slog.New(slog.DiscardHandler), NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	op := ops[0]
	if _, err := m.invoke(t.Context(), op, nil, ops); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("accepted without caller", err)
	}
	for _, actor := range []string{"viewer", "local", "duty"} {
		token, _, err := store.Issue(t.Context(), "maintainer", actor, security.Limits{}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		ctx := WithIdentity(t.Context(), Identity{Token: token, Policy: policy, RequestID: "test-" + actor})
		req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: json.RawMessage("{}")}}
		reply, err := m.call(ctx, op, req, ops)
		if err != nil {
			t.Fatal(err)
		}
		body := reply.Content[0].(*mcp.TextContent).Text
		if actor != "duty" {
			if !reply.IsError || !strings.Contains(body, "permission_denied") || strings.Contains(body, "PRIVATE") {
				t.Fatalf("%s: %s", actor, body)
			}
			if _, err := m.invoke(ctx, op, nil, ops); !errors.Is(err, operator.ErrDenied) {
				t.Fatalf("native invocation allowed for %s: %v", actor, err)
			}
			continue
		}
		if reply.IsError || !strings.Contains(body, "PRIVATE") {
			t.Fatal(body)
		}
		if _, err := m.invoke(ctx, native, nil, ops); !errors.Is(err, operator.ErrDenied) {
			t.Fatal("accepted without access declaration", err)
		}
		m.ceiling["sensitive_read"] = false
		if _, err := m.invoke(ctx, op, nil, ops); !errors.Is(err, operator.ErrDenied) {
			t.Fatal("accepted despite host ceiling", err)
		}
	}
}

func TestSwitchNestedActionPermissions(t *testing.T) {
	t.Parallel()
	item := map[string]any{
		"action":       map[string]any{"operation": "swtele.device.detail", "arguments": map[string]any{"target": "PRIVATE"}},
		"next_actions": []any{map[string]any{"operation": "swtele.collect.preview"}, map[string]any{"operation": "swtele.refresh"}},
		"route":        map[string]any{"action": "forward"},
	}
	cleanSuggestions(item, func(row map[string]any) bool { return row["operation"] == "swtele.collect.preview" })
	if item["action"] != nil || len(item["next_actions"].([]any)) != 1 || item["route"].(map[string]any)["action"] != "forward" {
		t.Fatal(item)
	}
}

func TestSwitchPreviewRendersOnlyAuthorizedArguments(t *testing.T) {
	t.Parallel()
	for _, op := range swtele.Operations() {
		if op.ID != "swtele.collect.preview" {
			continue
		}
		action := map[string]any{"cli": []any{"netops", "swtele", "collect", "--all"}}
		if !renderSuggestion(action, op, map[string]any{"environment": "lab", "select": []string{"id=sw01"}, "native-only": true, "max-age": "0s"}) {
			t.Fatal("invalid preview")
		}
		argv := action["cli"].([]string)
		if !slices.Equal(argv[:3], []string{"netops", "swtele", "collect"}) || slices.Contains(argv, "--all") || !slices.Contains(argv, "--dry-run") || !slices.Contains(argv, "--select=id=sw01") {
			t.Fatal(argv)
		}
		return
	}
	t.Fatal("missing preview")
}

func TestSwitchMemberSelection(t *testing.T) {
	t.Parallel()
	op := sampleOperation("swtele.impact", "read")
	props := op.InputSchema["properties"].(map[string]any)
	props["maintenance"] = map[string]any{"type": "boolean"}
	query := "SW01 的 Eth-Trunk5 拔一根会怎么样"
	idx := newOperationIndex([]catalogEntry{{op: op}})
	if result := idx.search(query, 1); len(result.Matches) != 1 || result.Clarification == "" {
		t.Fatalf("older read would remove the whole bundle: %+v", result)
	}
	props["each-member"] = map[string]any{"type": "boolean"}
	idx = newOperationIndex([]catalogEntry{{op: op}})
	for _, tc := range []struct{ q, tip string }{
		{query, "each-member=true"},
		{"SW01 Po1 拔掉一根", "each-member=true"},
		{"SW01 Po1 检修 GE1/0/2", "指定的物理成员口"},
		{"检修 SW01 Po1 会怎样", "整组退出"},
	} {
		got := idx.search(tc.q, 1)
		if len(got.Matches) != 1 || got.Clarification != "" || !strings.Contains(got.Matches[0].Description, tc.tip) {
			t.Errorf("%s: %+v", tc.q, got)
		}
	}
}

func TestSwitchMaintenanceScope(t *testing.T) {
	t.Parallel()
	var entries []catalogEntry
	for _, op := range suite.Operations() {
		entries = append(entries, catalogEntry{op: op})
	}
	idx := newOperationIndex(entries)
	for _, tc := range []struct{ query, prefix, clarification string }{
		{"SW01 Po1 单成员检修", "each-member=true", ""},
		{"SW01 Po1 如果任意一条成员中断", "each-member=true", ""},
		{"SW01 Po1 逐个检修成员，剩余带宽够吗", "each-member=true", ""},
		{"SW01 Eth-Trunk7 每个成员分别断开时的风险", "each-member=true", ""},
		{"SW01 Po1 拔出一根线", "each-member=true", ""},
		{"SW01 停用 BAGG2 其中一条成员链路", "each-member=true", ""},
		{"SW01 检修一个聚合组 Po1", "整组退出", ""},
		{"SW01 Po1 整组退出", "整组退出", ""},
		{"SW01 整机退出会影响哪些设备", "省略 port", ""},
		{"SW01 检修单口", "maintenance=true", "端口名"},
		{"SW01 检修聚合组", "maintenance=true", "端口名"},
		{"SW01 Po1 和 Po10 一起检修", "一个物理口", "同时"},
		{"SW1 和 SW10 同时检修", "一台设备", "同时"},
		{"SW01 GE1/0/1 与 GE1/0/2 同时检修", "一个物理口", "同时"},
		{"SW01 下电，Po1 还能连吗", "maintenance=true", "整台设备"},
	} {
		got := idx.search(tc.query, 3)
		if len(got.Matches) != 1 || got.Matches[0].Operation != "swtele.impact" ||
			!strings.Contains(strings.Split(got.Matches[0].Description, "。")[0], tc.prefix) ||
			(got.Clarification == "") != (tc.clarification == "") || !strings.Contains(got.Clarification, tc.clarification) {
			t.Errorf("%s: %v", tc.query, got)
		}
	}
}
