package server

const fabricRouting = " 查询交换网络先明确快照类型和设备范围。找最新快照先用 fabric_snapshot_list 枚举候选，再用 fabric_snapshot_show 核对 configuration 或 runtime 各成员的 observed_at 和 time_basis。列表按 ID 排序，按同范围同类型的观测时间判断新旧，回报选中的快照 ID。时间缺失、相同或成员时间交错时列出候选和依据。全网巡检用 fabric_status 和 fabric_check，终端定位用 fabric_locate，端到端路径用 fabric_path，维护评估用 fabric_impact。资源分配先预览，恢复计划以执行回执为起点。列出缺少的证据。Motor 托管设备交给 Motor 审批，独立设备由运维人员按已审计划执行。"

var fabricWorkflows = []workflowPrompt{
	{"fabric_inspect", "按快照巡检", "scope", "设备范围或快照 ID", "先明确配置巡检需要 configuration，还是运行巡检需要 runtime。fabric_snapshot_list 按 ID 排序，用 fabric_snapshot_show 核对同类型、同范围候选的成员、observed_at 和 time_basis。比较每个成员的观测时间，报告实际使用的快照 ID。缺少时间、时间打平或成员时间交错时列出各候选和依据。用 fabric_status、fabric_check 检查状态，差异用 fabric_diff，标明未覆盖的设备。"},
	{"fabric_endpoint", "定位终端与路径", "target", "终端 IP、MAC，或路径的源与目的", "单个终端用 fabric_locate。遇到 scope_ambiguous 或 ambiguous，先确认 region、vrf、vlan 或 vni，禁止自动选择第一个匹配项。两个端点之间用 fabric_path，分别限定 src-region、src-vrf、dst-region 和 dst-vrf。结合 fabric_topology 核对每一段的设备、端口和覆盖范围。路径不完整时指出缺少哪一段观测。"},
	{"fabric_maintenance", "评估维护影响", "switch", "准备维护的交换机和快照", "先用 fabric_switch_show 核对目标设备，再用 fabric_impact 分析维护时涉及的链路、终端和冗余情况；用 fabric_check 核实维护前异常。说明影响范围及尚待采集的证据。"},
	{"fabric_allocation", "处理资源申请与接线", "request", "租户、网络、设备或服务器接线申请", "先用 fabric_capacity、fabric_port_free 核对容量和端口。按申请预览，网络用 fabric_network_add 或 fabric_network_remove，租户用 fabric_tenant_add，设备用 fabric_switch_add 或 fabric_switch_remove，端口回收用 fabric_port_release，单口、聚合和批量接线统一用 fabric_assign。仅在明确要求扩展已声明网络时传入 extend-networks，核对扩展范围。说明目标、意图差异和拟议计划。用户明确要求保存且具备 plan 和 save 授权时，取本次预览的 result.revision，作为 revision 传入相应的保存工具，如 fabric_network_add_save、fabric_tenant_add_save、fabric_port_release_save 或 fabric_assign_save，返回计划摘要。如收到 intent_changed，先向用户核对当前正式意图和上次结果，取得处理决定后再继续。"},
	{"fabric_change_review", "审阅变更与恢复方案", "reference", "意图工件、已有计划摘要或执行回执", "用 fabric_change_plan 从意图工件生成计划，用 fabric_change_show 审阅基线与范围。检查固定快照、环境和 execution_owner。motor 托管设备仅交给 Motor 按自身清单重新规划审批。仅 cli 托管的独立设备可用 fabric_change_apply 获取人工命令。未知或混合归属停止交接。禁止直接执行设备变更。执行后用 fabric_change_verify 按原回执复核。需恢复时用 fabric_change_rollback_plan 按执行回执和目标生成新的独立计划，再审阅与交接。"},
}
