package server

const netopsRouting = " 终端接入排障用 netops_diagnose，保留候选和缺证，不自动补采。跨模块离线定位用 netops_locate，两端路径用 netops_path，巡检用 netops_check。需要复查特定采集时传 collection。报告返回的来源、证据标识和缺测项。issues 或 next_actions 提示缺证时，离线请求到此结束。"

var netopsWorkflows = []workflowPrompt{
	{"netops_locate_evidence", "从历史观测定位终端", "target", "目标 IP 或 MAC", "用 netops_locate 查询完整 IP 或 MAC。按来源说明登记记录和设备观测，列出返回的采集 ID、接口及观测时间。多个转发域时列出区域、VRF 和 VNI，保留每条候选及其时效，确认后才用 next_actions 缩小范围。"},
	{"netops_path_evidence", "按固定采集追踪两端路径", "endpoints", "源、目的地址和可用采集 ID", "用 netops_path 传入 source 和 destination。需要复现时用 collection 列表按 fabric=ID、swtele=ID 或 wireless=ID 固定证据。按接入、无线及交换转发分段展示观测来源和时间。保留缺失、冲突或无法证明的连接，只有 junctions 中已核实的接口可以连接两段。按 impact 区分已匹配的接入和登记证据、待核的策略和监控绑定，路径证据不能证明业务中断或恢复。"},
	{"netops_check_evidence", "查询已有巡检结果", "scope", "设备范围或采集 ID", "用 netops_check 查询已有检查。可用 select 和 exclude 筛选设备，用 collection 固定采集，用 pagination.next_offset 翻页。分别说明设备、规则、状态及缺少的评估证据。"},
	{"netops_change_review", "审阅变更与人工交接", "reference", "计划或执行回执 ID", "用 netops_change_show 审阅已有计划或执行回执。用户需要下发命令时返回工具给出的 requires_operator、环境和 CLI 参数。设备回读需用户明确要求并由服务授予 verify。"},
}
