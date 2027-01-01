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
	{"netops.review", " 复核故障恢复用 netops_review。分列配置、运行和业务验证。没有同目标端到端记录时保留待验证，交接步骤仅供人工执行。", nil},
	{"netops.patrol", " 日常巡检或交接班先用 netops_patrol，报告授权范围、最近未完成轮次及证据中断，按严重度和已证影响安排处理。", []workflowPrompt{
		{"netops_shift_review", "交接班巡检", "scope", "关注的业务范围", "先用 netops_patrol 读取授权范围。无线事件按 event.priority 和 event.related 复查。关联组按规则条数统计，不能当作故障数或人数。可传 event 引用复核，查不到不等于恢复。先列证据缺口，区分规则命中、影响待核实和证据不足。按业务严重度、已证影响和新增恶化排序。记录来源、两批 ID、范围和观测时间。需要下钻时用结果中的模块再次调用 netops_patrol，带 module 和 detail=true。只在 comparable 为真且该项 change 可比时描述变化。按返回的 next_action 下钻，不据此核销。优先用 result.handoffs 的 item_index、action_index 对应明细和 next_actions，按 mode=fixed 交接两批与对象。换身份时按原批次和授权线索人工重选，不能唯一匹配则停止。其他周期更新仅提示另行复核。"},
	}},
	{"fabric.patrol", " Fabric 日常变化先查 fabric_patrol，按 region 下钻，分清证据中断与故障。", nil},
	{"fabric.peers.inspect", " 用 fabric_peers_inspect 检查 underlay 或 overlay 邻接，issues=true 包含待核。", nil},
	{"fabric.gateway.inspect", " 用 fabric_gateway_inspect 检查分布式网关一致性，缺少配置意图的差异须待核。", nil},
	{"fabric.route.receipts", " 已知 IPv4 时先用 fabric_route_receipts 查找已有的点查回执，需匹配 VRF 和区域。", nil},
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
	{"fabric.endpoint.lookup", " 已知授权 IP 或 MAC 时用 fabric_endpoint_lookup 分域定位，区分本地接入与远端学习。", nil},
	{"fabric.route.lookup", " 用 fabric_route_lookup 复核已点查的同一 IPv4 和 VRF，仅代表 IP RIB。", nil},
	{"fabric.diagnose", "", fabricScenarios},
	{"fabric.change.verify", "", fabricVerification},
	{"wireless.patrol", " 无线接班先查 wireless_patrol，分别报告采集覆盖、历史参考和影响待核实项。", []workflowPrompt{
		{"wireless_shift_review", "无线值班交接", "scope", "关注的无线业务或风险", "先用 wireless_patrol 查看授权范围。需要时用 focus=ap 或 redundancy 聚焦。按 event.ref 跟踪事件。event.related 表示同一时间窗的关联线索，保留每条原始告警。rule_passed 只表示本轮规则通过。assessment 只描述观测变化，单侧可见不能证明失去保护。核对 coverage.latest、评估批次、观测时间和 gaps。coverage.reference 是同批或历史 AP 清单，checks 是历史参考，不能加到当前异常。failures 包含 needs_verification，规则命中本身不能证明业务中断。优先用返回的 next_action 原参数复核，同批 ap.peers 核实主备，重复 MAC 保留授权范围。没有两轮可比证据不能确认恢复。禁止自动补采、处置和核销。"},
	}},
	{"wireless.coverage", " 核对采集覆盖用 wireless_coverage，区分最近尝试、回退与实际观测时间。", nil},
	{"wireless.redundancy", " 核对主备全貌用 wireless_redundancy，先检查覆盖与时效，单侧可见仅供核实。", nil},
	{"wireless.controller.list", wirelessEvidenceRouting, wirelessEvidenceWorkflows},
	{"wireless.collection.resolve", wirelessCollectionRouting, []workflowPrompt{wirelessCollectionSelection}},
	{"wireless.ap.peers", wirelessPeerRouting, []workflowPrompt{wirelessAPRedundancy}},
	{"wireless.risk.summary", wirelessRiskRouting, []workflowPrompt{wirelessRiskTriage}},
	{"wireless.assessment.list", "", []workflowPrompt{wirelessRiskReview}},
	{"wireless.status", wirelessRouting, wirelessWorkflows},
	{"swtele.ledger.list", swteleRouting, swteleWorkflows},
	{switchReview, " 交换网复核用 swtele_review，分列配置、运行和业务证据。缺少端到端验证时保留待确认。", nil},
	{"swtele.impact", " 交换机或链路检修前用 swtele_impact，传 maintenance=true，区分整机、聚合口和成员口。只说拔一根时按工具声明用 each-member=true 逐根推演，未提供此参数则先确认成员口。按原批次说明可能影响、剩余冗余和证据缺口，不得据此批准停机。", nil},
	{"baseline.check", baselineRouting, baselineWorkflows},
	{"baseline.assess", "", []workflowPrompt{
		{"baseline_inspect_configuration", "离线检查与逐项诊断", "scope", "设备名、资产 ID、管理地址或已有设备键", baselineAIRouting},
		{"baseline_verify_configuration", "复验配置偏差", "finding_id", "原报告中的问题标识", baselineProof},
	}},
	{"bam.ip", bamRouting, bamWorkflows},
	{endpointDiagnosis, " 单终端访问故障先用 netops_diagnose_endpoint 核对到第一跳的离线证据。事发时段用含时区的 from 和 until，网关候选不能证明业务恢复。", []workflowPrompt{
		{"netops_endpoint_evidence", "分辨事发与当前的终端接入", "target", "终端 IP 或 MAC、事发时段和已知网络范围", "用 netops_diagnose_endpoint 核对接入、授权、上联和网关候选。缺目标或事发起止时间与时区时追问。from 和 until 成对使用 RFC3339。整批回放用 collection，不与时间混用。交接复验按 handoffs 的 action 下标读取 next_actions，只传原 target 和 recheck，先核对 verification.status，缺批或结论变化时停止，禁止改查最新批次。按批次和实采时间分列事发、当前、待核证据与下一步。配置、运行和业务分别陈述，不用当前端口倒推历史，不自动补采或访问外部服务。"},
	}},
	{"netops.locate", netopsRouting, netopsWorkflows},
	{diagnosisID, " 无线报障先用 netops_diagnose 核对 symptom 和报障时段，仅联查已授权来源。", []workflowPrompt{
		{"netops_wireless_ticket", "无线用户报障与跨模块核查", "symptom", "现象、发生时段和目标服务，避免填写账号或凭据", "先核实报障现象和发生时段，按授权参数用 netops_diagnose 查询终端 IP 或 MAC。连接失败选 connect，网速慢选 slow，频繁掉线选 disconnect，漫游异常选 roam，地址异常选 address，服务不可达选 unreachable 并传目标 to。先根据 symptom_assessment 的 state 和 summary 说明能否核实报障现象，再列出证据和下一步。掉线或漫游未给时间时先问发生时段和时区。只在授权参数支持时按时段查询，仅用时段内证据确认 IP 或已授权账号对应的终端，身份冲突时请提供当时的完整 MAC。仅有失败回执时先核实采集，单次未见、缺采、换 AP 或重关联均不能证明掉线，不用当前状态解释过去。若有 window.presence，请区分单台未见与整轮未见。seen_again 只表示同一 SSID 再次观察到关联。在线会话、VLAN 相符、端口 Up 都不能确认业务恢复，保活计数变化只能作为线索。按 facts、exclusions、hypotheses、impact、gaps 和 next_steps 区分相关证据和旁证，不复述账号，不自动补采或处置。"},
	}},
}

func (p workflowPrompt) arguments() []*mcp.PromptArgument {
	args := []*mcp.PromptArgument{{Name: p.argument, Description: p.description}}
	if p.name == "baseline_verify_configuration" && strings.Contains(p.workflow, "report_ref") {
		args = append(args, &mcp.PromptArgument{Name: "device_key", Description: "原问题设备键"}, &mcp.PromptArgument{Name: "report_ref", Description: "已固定的原报告引用"})
	}
	return args
}

func (p workflowPrompt) register(server *mcp.Server) {
	server.AddPrompt(&mcp.Prompt{
		Name: p.name, Title: p.title, Description: p.description,
		Arguments: p.arguments(),
	}, p.get)
}

func (p workflowPrompt) get(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	messages := []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: p.workflow}}}
	supplied := 0
	for _, arg := range p.arguments() {
		value, ok := req.Params.Arguments[arg.Name]
		if !ok {
			continue
		}
		supplied++
		if len(value) > 4096 {
			return nil, errors.New("提示词参数无效")
		}
		if strings.TrimSpace(value) != "" {
			messages = append(messages, &mcp.PromptMessage{Role: "user", Content: &mcp.TextContent{Text: arg.Description + "\n" + value}})
		}
	}
	if supplied != len(req.Params.Arguments) {
		return nil, errors.New("提示词参数无效")
	}
	return &mcp.GetPromptResult{Description: p.title, Messages: messages}, nil
}
