package server

const wirelessEvidenceRouting = " 固定批次排障从 wireless_controller_list 获取控制器和各维度有效批次。无线终端先用 wireless_client_associations 核对候选，再用 wireless_client_diagnose 诊断。巡检用 wireless_assessment_list 查批次，再用 wireless_risk_list 与 wireless_risk_compare 复核。"

const wirelessRouting = " 查 lab 或其他环境的最新无线运行快照时，先用 wireless_snapshot_list 枚举，再用 wireless_snapshot_show 比较相同控制器范围的成员观测时间。报告选用的快照 ID、时间与缺测成员。列表顺序和摘要大小不能表示新旧。时间缺失、持平或交错时列出候选。将选定 ID 传给后续每个查询。定位终端优先用 MAC 或 IP 调用 wireless_find、wireless_client，认证用 wireless_auth。查重复 IP、地址冲突和多个终端争用地址时用 wireless_conflicts。默认隐藏账号、SSID 和 AP 名。仅在用户明确需要且 HTTP 请求获 sensitive_read 授权时传 include_sensitive=true。stdio 使用默认投影。仅在用户要求实时观测且具备相应授权时联机。离线设计用 wireless_change_plan 和 wireless_change_show。设备写入由人工确认执行。"

var wirelessEvidenceWorkflows = []workflowPrompt{
	{"wireless_station_evidence", "按采集批次排查终端", "target", "终端 IP 或 MAC", "从 wireless_controller_list 获取本次可见的控制器及终端维度的有效批次，保留最近失败及回退标记。用同一个 collection_id 调用 wireless_client_associations 查看候选。核实唯一关联后调用 wireless_client_diagnose，用 wireless_auth_sessions 按完整 MAC 核对授权 VLAN 与采样时间。缺证时列出缺失维度，不自行补采。"},
	{"wireless_ap_evidence", "按控制器排查 AP", "scope", "控制器或 AP 范围", "从 wireless_controller_list 选择控制器，用 wireless_controller_get 复核批次和设备键。用 wireless_ap_list 查 AP，按同一 collection_id、device_key 和 ap_key 调用 wireless_ap_get、wireless_radio_list 和 wireless_bss_list，必要时用 wireless_client_list 筛选弱信号终端。按 next_offset 翻页，保留原筛选条件。"},
	{"wireless_risk_review", "复核两次无线巡检", "scope", "控制器范围或规则", "用 wireless_assessment_list 选取同一范围的两次巡检。用 wireless_risk_list 查看对象和证据，再向 wireless_risk_compare 传入 before 和 after。分别汇报新增、持续、解除与不可比，说明缺测或策略变化。对象消失不能证明风险已解除。"},
}

var wirelessWorkflows = []workflowPrompt{
	{"wireless_evidence", "选择无线运行证据", "scope", "控制器范围、快照 ID 或工件目录", "用 wireless_snapshot_list 和 wireless_snapshot_show 核对同范围的成员、观测时间和采集结果。给出快照 ID，注明超时的控制器与无法核实的维度。需要导入回显时先用 wireless_cache_import_preview 核对工件，由人工使用 CLI 导入。需要新观测时先用 wireless_collect_preview 确认控制器和采集范围，再按采集授权使用 wireless_collect。"},
	{"wireless_station", "定位终端并核对认证", "target", "终端 MAC 或 IP", "在同一快照用 wireless_find 找候选，遇到多个 MAC 时逐项列出。用 wireless_client 核实控制器、AP 编号、射频、信道和接入 VLAN，用 wireless_auth 匹配同一 MAC 的认证方式和授权 VLAN。用 wireless_conflicts 查有争议的 IP。记录观测时间和缺测成员。默认省略账号、SSID 和 AP 名。只有 HTTP 请求具备 sensitive_read 且用户要求查看时才传 include_sensitive=true。"},
	{"wireless_radio", "排查 AP、射频与漫游", "target", "终端 MAC 或有问题的频段", "用 wireless_ap 查 AP 状态与弱信号终端，用 wireless_rf 查频段、信道和利用率。用 wireless_roam 核对同一 MAC 的漫游轨迹与时间窗。默认按设备和 AP 编号报告。固定快照缺少该终端轨迹时说明缺项。"},
	{"wireless_health_watch", "巡检与采样", "scope", "控制器范围、巡检条件或采样轮数", "离线巡检用 wireless_health 和 wireless_status，列出触发规则、跳过项和观测时间。用户要求且获授权时用 wireless_watch，默认一轮，指定正整数 rounds 可执行多轮。HTTP 请求取消即停止。经 stdio 启动的任务用返回的票据查询状态或取消。汇报完成与失败轮数。"},
	{"wireless_station_change", "设计与复核终端处置", "request", "处置动作、终端 MAC、控制器范围或已有执行回执", "先用 wireless_find、wireless_client 或 wireless_block_list 确认控制器和终端。获 plan 授权后按申请范围传目标 MAC 和固定快照，用 wireless_change_plan 离线规划。解析失败时检查 result.issues 和缺失控制器，不自动扩大或缩小范围。仅 block 或 unblock 可请求保存。传完整 plan_id 给 wireless_change_show，核对步骤、关联踢线的 requires、影响、保存策略及逐设备摘要。命令细节由人工在本地 CLI 审阅。wireless_change_apply 仅交接人工执行，requires_operator 不表示已下发。取得 execution_id 且用户要求并获 verify 授权后，才用 wireless_change_verify 只读复核。分别报告 runtime_verified、save_acknowledged、startup_verified。仅有保存应答时保留 needs_review，不推断启动配置已生效，不重发。中途停止时报告已核实步骤、stopped 和 not_checked。"},
}
