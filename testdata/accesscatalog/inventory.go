package main

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/operator"
)

// inventory uses the same declarations as both transports. A bound operation
// can be hidden by policy. A static report never grants access.
func inventory(bound map[string]operator.Operation) {
	native, closeSession := suite.Session()
	defer closeSession()
	personal := make(map[string]operator.Operation, len(native))
	all := maps.Clone(bound)
	for _, op := range native {
		personal[op.ID] = op
		all[op.ID] = op
	}
	var doc strings.Builder
	doc.WriteString("# 操作清单\n\n")
	fmt.Fprintf(&doc, "本次构建有 %d 个个人 stdio 操作和 %d 个环境绑定声明，合并同名项后共 %d 项。由 `go run ./net-mcp/testdata/accesscatalog -markdown` 生成。\n\n", len(personal), len(bound), len(all))
	doc.WriteString("完整工具名将操作 ID 中的点替换为下划线。紧凑模式读取 `gatework://capabilities/<module>` 的 tool 字段。下表显示绑定端的权限与范围，部署上限、策略、令牌和设备范围仍可缩小可见集合。仅 stdio 的操作列出个人参数。operator_cli 仅返回人工交接说明。\n")
	counts := map[string]int{}
	for id := range all {
		module, _, _ := strings.Cut(id, ".")
		counts[module]++
	}
	last := ""
	for _, id := range slices.Sorted(maps.Keys(all)) {
		module, _, _ := strings.Cut(id, ".")
		if module != last {
			fmt.Fprintf(&doc, "\n## %s · %d 项\n\n| 操作 | 用途 | 效果 | 权限 | 范围 | 必填参数 |\n|---|---|---|---|---|---|\n", module, counts[module])
			last = module
		}
		op := all[id]
		permission, scope := "仅 stdio", "—"
		if deployed, ok := bound[id]; ok {
			op = deployed
			permission, scope = op.ManagedAccess()
			if permission == "" || scope == "" {
				permission, scope = "未声明", "不可见"
			}
		}
		required := strings.Trim(fmt.Sprint(op.InputSchema["required"]), "[]")
		if required == "<nil>" || required == "" {
			required = "—"
		}
		desc := strings.Join(strings.Fields(op.Description), " ")
		if table, ok := op.InputSchema["properties"].(map[string]any); ok {
			if field, ok := table["table"].(map[string]any); ok && field["enum"] != nil {
				desc += fmt.Sprintf(" 表 %v", field["enum"])
			}
		}
		fmt.Fprintf(&doc, "| `%s` | %s | %s | %s | %s | %s |\n", id, cell(desc), cell(op.Effect), cell(permission), cell(scope), cell(required))
	}
	if _, err := fmt.Fprint(os.Stdout, doc.String()); err != nil {
		panic(err)
	}
}

func cell(s string) string {
	return strings.NewReplacer("|", "\\|", "<", "&lt;", ">", "&gt;").Replace(s)
}
