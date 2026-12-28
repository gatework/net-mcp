package server

import (
	"context"
	"errors"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type workflowPrompt struct {
	name, title, argument, description, workflow string
}

var guides = []struct {
	anchor, routing string
	workflows       []workflowPrompt
}{
	{"assurance.port.observe", "需要核对 Netdisco 和 Zabbix 时使用 assurance_port_observe，分别说明两端来源、采样时间与缺口。仅有终端 IP 或 MAC 时先用 assurance_endpoint_locate。", []workflowPrompt{
		{"assurance_port_review", "核对端口和监控状态", "target", "清单设备 ID 和端口名", "用 assurance_port_observe 查询显式绑定的端口。分别报告发现时间、采样时间、未解决问题和覆盖缺口。观测冲突或过期时要求人工复核，缺样不能视为零流量。"},
	}},
	{"zabbix.host.get", "用 zabbix_host_get 核对监控状态，用 zabbix_problem_list 查看未解决问题。用 zabbix_traffic 查看窗口流量和采样覆盖。", nil},
	{"firemon.search.plan", firemonRouting, firemonWorkflows},
	{"fabric.status", fabricRouting, fabricWorkflows},
	{"fabric.object.resolve", fabricEvidenceRouting, fabricEvidenceWorkflows},
	{"fabric.diagnose", "", fabricScenarios},
	{"fabric.change.verify", "", fabricVerification},
	{"wireless.controller.list", wirelessEvidenceRouting, wirelessEvidenceWorkflows},
	{"wireless.status", wirelessRouting, wirelessWorkflows},
	{"swtele.ledger.list", swteleRouting, swteleWorkflows},
	{"baseline.check", baselineRouting, baselineWorkflows},
	{"baseline.assess", baselineAIRouting, []workflowPrompt{
		{"baseline_inspect_configuration", "离线检查与逐项诊断", "scope", "固定证据和设备键", baselineAIRouting},
		{"baseline_verify_configuration", "复验配置偏差", "finding_id", "原报告中的问题标识", "用 baseline_recheck 核验更晚的独立证据。只有 config_resolved 表示配置销项。业务恢复另验。"},
	}},
	{"bam.ip", bamRouting, bamWorkflows},
	{"netops.locate", netopsRouting, netopsWorkflows},
}

func (p workflowPrompt) register(server *mcp.Server) {
	server.AddPrompt(&mcp.Prompt{
		Name: p.name, Title: p.title, Description: p.description,
		Arguments: []*mcp.PromptArgument{{Name: p.argument, Description: p.description}},
	}, p.get)
}

func (p workflowPrompt) get(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	messages := []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: p.workflow}}}
	for name, value := range req.Params.Arguments {
		if name != p.argument || len(value) > 4096 {
			return nil, errors.New("提示词参数无效")
		}
		if strings.TrimSpace(value) != "" {
			messages = append(messages, &mcp.PromptMessage{Role: "user", Content: &mcp.TextContent{Text: p.description + "\n" + value}})
		}
	}
	return &mcp.GetPromptResult{Description: p.title, Messages: messages}, nil
}
