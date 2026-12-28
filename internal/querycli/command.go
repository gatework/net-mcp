package querycli

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/net-mcp/internal/observe"
	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
)

type object = map[string]any

type invocation struct {
	config, profile, contract string
	op                        operator.Operation
	args                      object
}

// The query surface is the same in all three binaries. Building the help tree
// must not open private configuration files or initialize any provider.
func (in *invocation) command(name string) *cobra.Command {
	root := &cobra.Command{Use: name, Short: "查询网络观测和本地证据", SilenceErrors: true, SilenceUsage: true, Version: cli.Version()}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetHelpCommand(&cobra.Command{Use: "help", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Root().Help() }})
	flags := root.PersistentFlags()
	flags.StringVar(&in.config, "config", "", "net-mcp.yml 配置路径")
	flags.StringVar(&in.profile, "profile", "", "使用指定的远程 MCP 服务")
	cli.FormatFlags(flags)
	flags.StringVar(&in.contract, "json-contract", "v2", "JSON 输出契约，v2 或迁移期 v1")
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if cmd.Flags().Changed("profile") && strings.TrimSpace(in.profile) == "" || cmd.Flags().Changed("config") && strings.TrimSpace(in.config) == "" {
			return cli.ErrUsage
		}
		return cli.ValidateFormat(cmd)
	}
	if name != "net-mcp" {
		in.addModule(root, name)
		return root
	}
	for _, module := range []string{"netdisco", "zabbix", "assurance"} {
		in.addModule(group(root, "query."+module), module)
	}
	for _, name := range []string{"show", "validate"} {
		op := operator.Operation{ID: "config." + name, Description: "显示脱敏配置摘要"}
		if name == "validate" {
			op.Description = "验证配置、清单与绑定"
		}
		in.add(root, op.ID, op)
	}
	return root
}

func (in *invocation) addModule(root *cobra.Command, module string) {
	for _, op := range observe.QueryCatalog(module) {
		name := strings.TrimPrefix(op.ID, module+".")
		in.add(root, name, op)
		if module != "assurance" {
			continue
		}
		alias := map[string]string{
			"port.observe": "diagnose.port", "endpoint.locate": "diagnose.endpoint",
			"collections": "evidence.list", "model": "evidence.show", "compare": "evidence.compare",
		}[name]
		if alias != "" {
			in.add(root.Root(), alias, op)
		}
	}
}

func group(parent *cobra.Command, path string) *cobra.Command {
	for part := range strings.SplitSeq(path, ".") {
		name := strings.ReplaceAll(part, "_", "-")
		i := slices.IndexFunc(parent.Commands(), func(c *cobra.Command) bool { return c.Name() == name })
		if i >= 0 {
			parent = parent.Commands()[i]
			continue
		}
		child := &cobra.Command{Use: name, Args: cobra.NoArgs}
		child.Short = map[string]string{
			"query": "选择模块查询", "diagnose": "联合诊断端口或终端", "evidence": "列出、读取或比较历史证据", "config": "检查本机配置",
			"netdisco": "查询设备、端口、终端和报表", "zabbix": "查询主机、监控项、问题与流量", "assurance": "联合查询设备、监控与端口绑定",
			"report": "按类别查看报表", "host": "查找主机", "port": "查询端口", "item": "查找监控项", "device": "搜索设备或检查设备状态",
			"node": "查找终端", "binding": "检查端口绑定", "interface": "查看主机接口", "problem": "查询当前问题", "event": "查询历史事件",
		}[name]
		parent.AddCommand(child)
		parent = child
	}
	return parent
}

const operationKey = "gatework.dev/query-operation"

// Cobra may stop before RunE on malformed flags. Resolve the same operation
// for both early errors and successful invocations.
func operationID(cmd *cobra.Command) (string, bool) {
	id := cmd.Annotations[operationKey]
	if cmd.Flags().Lookup("module") == nil {
		return id, true
	}
	module, _ := cmd.Flags().GetString("module")
	switch module {
	case "assurance":
		return id, true
	case "netdisco", "zabbix":
		return module + "." + strings.TrimPrefix(id, "assurance."), true
	default:
		return id, false
	}
}

func (in *invocation) add(root *cobra.Command, path string, op operator.Operation) {
	cmd := group(root, path)
	cmd.Annotations = map[string]string{operationKey: op.ID}
	cmd.Short = op.Description
	if perm, scope := op.ManagedAccess(); perm == "sensitive_read" || scope == "environment" {
		cmd.Short += "（仅限获授权的 --profile）"
	}
	props, _ := op.InputSchema["properties"].(object)
	required, _ := op.InputSchema["required"].([]string)
	for k, v := range props {
		spec, _ := v.(object)
		key := flagName(k)
		help := fieldHelp(op.ID, k, spec)
		if slices.Contains(required, k) {
			help += "（必填）"
		}
		switch spec["type"] {
		case "integer":
			cmd.Flags().Int64(key, 0, help)
		case "boolean":
			cmd.Flags().Bool(key, false, help)
		case "array":
			cmd.Flags().StringSlice(key, nil, help)
		default:
			cmd.Flags().String(key, "", help)
		}
	}
	if props["since"] != nil && props["from"] != nil && props["till"] != nil {
		cmd.MarkFlagsRequiredTogether("from", "till")
		cmd.MarkFlagsMutuallyExclusive("from", "since")
	}
	if path == "evidence.list" || path == "evidence.show" {
		cmd.Flags().String("module", "assurance", "证据来源（netdisco、zabbix、assurance）")
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		in.op = op
		id, valid := operationID(cmd)
		if !valid {
			return cli.WithIssue(cli.ErrUsage, "module", "invalid_value")
		}
		in.op.ID = id
		if strings.HasPrefix(path, "config.") && in.profile != "" {
			return cli.ErrUsage
		}
		in.args = readFlags(cmd, props)
		if op.InputSchema != nil {
			return operator.InputValidator(op.InputSchema)(in.args)
		}
		return nil
	}
}

func flagName(key string) string { return strings.ReplaceAll(key, "_", "-") }

func readFlags(cmd *cobra.Command, props object) object {
	args := object{}
	f := cmd.Flags()
	for k := range props {
		key := flagName(k)
		if !f.Changed(key) {
			continue
		}
		switch f.Lookup(key).Value.Type() {
		case "int64":
			args[k], _ = f.GetInt64(key)
		case "bool":
			args[k], _ = f.GetBool(key)
		case "stringSlice":
			args[k], _ = f.GetStringSlice(key)
		default:
			args[k], _ = f.GetString(key)
		}
	}
	return args
}

func fieldHelp(id, key string, spec object) string {
	if s, _ := spec["description"].(string); s != "" {
		return s
	}
	if choices, _ := spec["enum"].([]string); len(choices) > 0 {
		return strings.Join(choices, "、")
	}
	if key == "device" && strings.HasPrefix(id, "netdisco.") && id != "netdisco.refresh" {
		return "设备管理 IP"
	}
	help := map[string]string{
		"device": "清单中的设备 ID", "port": "接口名称", "since": "时间窗口，例如 1h，与 --from 和 --till 互斥",
		"from": "起始 Unix 秒", "till": "截止 Unix 秒", "ip": "IP 地址", "mac": "MAC 地址", "query": "搜索条件", "q": "搜索条件",
		"limit": "最多返回的记录数", "before": "上一页的游标", "host_id": "Zabbix 主机 ID", "item_id": "Zabbix 监控项 ID",
		"item_ids": "监控项 ID，逗号分隔或重复指定", "collection_id": "证据批次 ID", "other_id": "用于比较的另一个批次 ID",
	}[key]
	if help == "" {
		return key
	}
	return help
}
