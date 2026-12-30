package server

// Keep each route in a separate sentence. The projected catalog publishes
// a sentence only when its caller can use every tool it names.
const (
	wirelessCollectionRouting = " 无线查询默认离线，有 collection_id 就沿用，未指定批次先用 wireless_collection_resolve，operation 传目标操作的短名，只有唯一推荐时才取该行的 collection_id。"
	wirelessPeerRouting       = " 核对 AP 双隧道、主备或同角色冲突用 wireless_ap_peers，须固定 collection_id、device_key、ap_key。"
	wirelessRiskRouting       = " 看单批巡检风险先用 wireless_risk_summary 区分已观测和待核实项，缺证不能判断健康。"
	wirelessEvidenceRouting   = " 用 wireless_controller_list 按 mgmt_ip 查授权控制器。查容量和剩余许可用 wireless_controller_get，缺值按未知报告。用 wireless_ap_list 按正整数 ap_id 或地址 ap_ip 定位 AP，传 inventory_only=true，按 unique=true 和 evidence_issues[].affected_fields 判断身份，单独影响 clients 的缺口不阻断定位。配置发现用 wireless_config_aps 与 wireless_config_services。核对配置与运行差异时，AP 用 wireless_ap_check，射频用 wireless_radio_check，广播用 wireless_service_check。弱信号名单用 wireless_client_list 传 weak=true。查认证会话用 wireless_auth_sessions，定位单个终端时传完整 MAC。终端先用 wireless_client_associations 查所有候选，唯一且无缺口再用 wireless_client_diagnose。用 wireless_risk_list 按 confirmation 查风险明细。复验用 wireless_assessment_list 选两次同范围巡检，再用 wireless_risk_compare 核对恢复证据，缺少历史数据不能判定健康。"
	wirelessRouting           = " 明确查询整批历史模型时，用 wireless_collections、wireless_members 查批次及成员，固定 collection_id 和 device_key，用 wireless_model 读表。查询导入快照用 wireless_snapshot_list 和 wireless_snapshot_show 核对同范围的成员时间，时间不明、持平或交错时保留候选。快照内定位用 wireless_find、wireless_client，认证用 wireless_auth。查重复 IP、地址冲突和多个终端争用地址时用 wireless_conflicts。仅用户明确要求且获授权时用 wireless_collect_preview 核对单台控制器和必要维度，再以相同参数调用 wireless_collect，配置采集须单独授权。离线设计用 wireless_change_plan 和 wireless_change_show，设备写入由人工确认。"
)

// An independent workflow cannot depend on an environment-wide grant or
// on a sibling operation that the projected directory may have removed.
var (
	wirelessCollectionSelection = workflowPrompt{
		"wireless_collection_selection", "为无线查询选择可用批次", "scope", "待查操作和可选的控制器键",
		"仅离线读取已有证据。已指定 collection_id 时沿用，不换批次。否则用 wireless_collection_resolve，operation 填当前授权目录中目标查询去掉模块前缀后的短名。已限定控制器时保留 device_key。只有目标为风险汇总或风险明细且指定了具体规则时，才传相同的 rule 以限定所需维度。核对 rows 的覆盖、时间、缺口和 recommended，只有唯一 recommended=true 才沿用该行的 collection_id。按 next_offset 保留筛选翻页。没有推荐时列出可用候选和原因，不能按首行、批次名称或不同表的最新值拼成一次采集。",
	}
	wirelessAPRedundancy = workflowPrompt{
		"wireless_ap_redundancy", "核对 AP 主备与冲突", "scope", "同批次的控制器键和 AP 键",
		"仅在授权范围离线核对。将同一条 AP 记录的 collection_id、device_key 和 ap_key 传给 wireless_ap_peers。逐项报告已核实的角色、对端和观测时间，区分主备副本、同角色冲突与证据不足。名称相同、空闲登记或只有一侧可见都不能证明主备配对。不能由单台 AP 推断整台控制器的角色、主备切换或终端漫游。不要扩大查询范围。",
	}
	wirelessRiskTriage = workflowPrompt{
		"wireless_risk_triage", "汇总当批无线风险", "scope", "固定采集批次和风险筛选",
		"离线调用 wireless_risk_summary，固定 collection_id 和已给定的设备范围。按规则、级别、策略和核实状态汇报原始发现条数，保留同一规则的不同策略分组。按 next_offset 续页。需要筛选时用 confirmation=observed 或 confirmation=needs_verification。报告覆盖、观测时间和缺口。不要将告警数当作故障设备数，也不能从单批结果判断已恢复。",
	}
	wirelessRiskReview = workflowPrompt{
		"wireless_risk_review", "复核两次无线巡检", "scope", "控制器范围或规则",
		"用 wireless_assessment_list 离线选取同一授权范围的两次已保存巡检，缺少基线时说明无法复验。向 wireless_risk_compare 传入 before 和 after，保持设备和规则范围。按 next_offset 续页，分别汇报新增、持续、已恢复和不可比较的对象及原因。只有明确失败变为明确通过、身份和策略一致且所有必要观测均更新的 resolved 项才算该规则在后批恢复。对象消失、证据复用、策略变化和缺测都不能证明恢复。不得自动补采。",
	}
)

var wirelessEvidenceWorkflows = []workflowPrompt{
	{"wireless_station_evidence", "按采集批次排查终端", "target", "终端 IP 或 MAC",
		"仅离线查询。指定控制器时用 wireless_controller_list 核实 device_key。未给批次时用 wireless_collection_resolve，operation=client.associations，限定同一设备范围，取唯一 recommended=true 的 collection_id。用完整 IP 或 MAC 作 target 调用 wireless_client_associations，按 next_offset 续页，保留原目标和同一授权范围内的全部候选。只有唯一且无缺口时，才在同批次用原目标调用 wireless_client_diagnose。已知完整 MAC 时可用 wireless_auth_sessions 独立核对授权 VLAN 和观测时间，认证记录不能证明已关联。缺测、多重关联或证据不可比时说明限制，不自行补采。"},
	{"wireless_ap_evidence", "按控制器排查 AP", "scope", "控制器或 AP 范围",
		"仅离线查询。已知控制器管理地址时用 wireless_controller_list 的 mgmt_ip 取得 device_key。已有批次时沿用，否则用 wireless_collection_resolve，operation=ap.list，沿用设备范围，取唯一 recommended=true 的 collection_id。用 wireless_ap_list 按正整数 ap_id 或 AP 地址 ap_ip 精确查找，编号只在控制器内有效。定位时传 inventory_only=true 仅读 AP 表，终端数留空。按 next_offset 保留原筛选续页。精确筛选后仅 unique=true 时下钻，核对 evidence_issues[].affected_fields，单独影响 clients 的缺口只使终端数未知。按 AP 所属的 device_key 用 wireless_controller_get 核对覆盖、容量和剩余许可。缺失的数值按未知报告。沿用同批次的 device_key 和 ap_key，用 wireless_ap_get、wireless_radio_list、wireless_bss_list 查实测，查弱信号名单时用 wireless_client_list 并传 weak=true。用 wireless_config_aps 和 wireless_config_services 看声明，wireless_ap_check 核对 presence，只有 capwap=Idle 才表示该时刻空闲。按 radio_id 用 wireless_radio_check 核对射频，取 BSS 行的完整 bssid 作 target 用 wireless_service_check 核对服务，不能用终端 MAC 替代。逐项报告 match、mismatch、unknown、not_applicable 和证据来源，不跨批拼接。"},
}

var wirelessWorkflows = []workflowPrompt{
	{"wireless_evidence", "选择无线运行证据", "scope", "控制器范围、快照 ID 或工件目录", "先用 wireless_current 查看各维度来源与缺口，按需用 wireless_collections、wireless_members、wireless_model 读取固定批次。用 wireless_snapshot_list 和 wireless_snapshot_show 核对同范围的成员、观测时间和采集结果。给出快照 ID，注明超时的控制器与无法核实的维度。需要导入回显时先用 wireless_cache_import_preview 核对工件，由人工使用 CLI 导入。需要新观测时先用 wireless_collect_preview 确认控制器和采集范围，仅经采集授权用 wireless_refresh 限定 select 和 dimension，保存新批次 ID 后重新核对。"},
	{"wireless_station", "定位终端并核对认证", "target", "终端 MAC 或 IP", "优先用 wireless_model 在固定批次查 clients，按 mac 或 ip 精确筛选，再按同一 mac 核对 dot1x_sessions、mac_sessions、ip_conflicts、blocked_macs，缺测或时间不可比时保留疑点。使用导入快照时在同一快照用 wireless_find 找候选，遇到多个 MAC 时逐项列出。用 wireless_client 核实控制器、AP 编号、射频、信道和接入 VLAN，用 wireless_auth 匹配同一 MAC 的认证方式和授权 VLAN。用 wireless_conflicts 查有争议的 IP。记录观测时间和缺测成员。默认省略账号、SSID 和 AP 名。只有 HTTP 请求具备 sensitive_read 且用户要求查看时才传 include_sensitive=true。"},
	{"wireless_radio", "排查 AP、射频与漫游", "target", "终端 MAC 或有问题的频段", "固定批次用 wireless_model 查 controller 概览，按 ap_state 筛选 aps，按 ap_key、radio_id、min_usage_percent 筛选 radios，按 rssi_below 筛选 clients，翻页保留筛选。用 wireless_ap 查 AP 状态与弱信号终端，用 wireless_rf 查频段、信道和利用率。用 wireless_roam 核对同一 MAC 的漫游轨迹与时间窗。默认按设备和 AP 编号报告。固定快照缺少该终端轨迹时说明缺项。"},
	{"wireless_health_watch", "巡检与采样", "scope", "控制器范围、巡检条件或采样轮数", "离线巡检用 wireless_health 和 wireless_status，列出触发规则、跳过项和观测时间。需要补采时先核对用户授权，用 wireless_refresh 限定目标与维度并保存批次 ID。持续巡检交给运维人员。仅在托管 HTTP 目录具备 watch 和 collect 授权时可用 wireless_watch，并传 select 限定控制器和正整数 rounds 限定轮数。"},
	{"wireless_station_change", "设计与复核终端处置", "request", "处置动作、终端 MAC、控制器范围或已有执行回执", "先用 wireless_find、wireless_client 或 wireless_block_list 确认控制器和终端。获 plan 授权后按申请范围传目标 MAC 和固定快照，用 wireless_change_plan 离线规划。解析失败时检查 result.issues 和缺失控制器，不自动扩大或缩小范围。仅 block 或 unblock 可请求保存。传完整 plan_id 给 wireless_change_show，核对步骤、关联踢线的 requires、影响、保存策略及逐设备摘要。命令细节由人工在本地 CLI 审阅。wireless_change_apply 仅交接人工执行，requires_operator 不表示已下发。取得 execution_id 且用户要求并获 verify 授权后，才用 wireless_change_verify 只读复核。分别报告 runtime_verified、save_acknowledged、startup_verified。仅有保存应答时保留 needs_review，不推断启动配置已生效，不重发。中途停止时报告已核实步骤、stopped 和 not_checked。"},
}
