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
	{"netops.clock.check", " 检查时钟时搜索 netops.clock.check。用 current=true 或固定一对配置和运行批次。区分同步状态、时间源与偏移。", nil},
	{"netops.access.check", " 检查有线认证时搜索 netops.access.check，指定单个端口与证据。认证通过不能代替授权，无会话时保留缺证。", nil},
	{"netops.uplink.check", " 检查上联质量时搜索 netops.uplink.check，指定同一物理口两批独立观测 previous_id、runtime_id。缺证不能推断零增量或业务恢复。", nil},
	{"netops.port.check", " 用 netops_port_check 对照同一设备端口的 Baseline 配置和 SWTele 运行批次。", []workflowPrompt{
		{"netops_port_evidence", "对照端口配置与运行状态", "target", "设备键、端口，可指定一对批次", "用 netops_port_check 指定 device_key 和 port。复现历史时同时指定 configuration_id 和 runtime_id。查询当前时只附加 current=true，离线读取并记录返回的两个批次。不要混用两种方式。分别报告配置依据、实测管理状态、链路和时间。缺证时说明 issues 和下一步，停止推断。链路断开要核对端口用途和对端，不能由此断言业务故障。只有独立业务验证可证明恢复。不得自动补采或销项。"},
	}},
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
	{"wireless.collection.resolve", wirelessCollectionRouting, []workflowPrompt{wirelessCollectionSelection}},
	{"wireless.ap.peers", wirelessPeerRouting, []workflowPrompt{wirelessAPRedundancy}},
	{"wireless.risk.summary", wirelessRiskRouting, []workflowPrompt{wirelessRiskTriage}},
	{"wireless.assessment.list", "", []workflowPrompt{wirelessRiskReview}},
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
