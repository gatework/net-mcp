package server

const swteleRouting = " 列举台账或核对哪个批次最新时用 swtele_ledger_list，读取 latest 标记。已有 batch 直接传给业务操作；未指定批次的指标查询可直接读取当前已发布台账。接口 CRC 和丢包用 swtele_errors，端口反复上下线用 swtele_flap，光模块功率用 swtele_optics。报告实际读取的批次、设备和接口，后续沿用同一 batch。定位终端用 swtele_locate，查到核心的接入链用 swtele_path_access，查两个端点之间的路径用 swtele_path。部分证据只能定位到远端 VTEP、上联或多个候选时，列出缺测的设备、表项和链路。比较批次用 swtele_ledger_diff。清单维护通过工具获取人工 CLI 命令。"

var swteleWorkflows = []workflowPrompt{
	{"swtele_evidence", "选择台账和准备证据", "scope", "环境、范围或批次", "用 swtele_ledger_list 取已发布批次及 latest 标记，记录来源快照和观测时间。需要核对快照时用 swtele_snapshot_list 和 swtele_snapshot_show。默认只读已有证据。明确授权补采时用 swtele_collect_preview 确认设备，再用 swtele_refresh 指定 select，记录新 collection_id。整网采集和快照建账交由运维执行。"},
	{"swtele_endpoint", "定位终端与接入链", "target", "IP、MAC、站点或网络范围", "先在同一批次用 swtele_locate 核对 IP、MAC、VRF、VLAN 和候选接入口，用 swtele_path_access 查询终端到核心的链路。按需用 swtele_ledger_arp、swtele_ledger_fdb、swtele_ledger_evpn 核对设备表项。分别说明本地接入口、无线 AP、途中上联和远端 VTEP 的证据。地址重复或缺少一跳时保留候选。"},
	{"swtele_forwarding", "查询路由与拓扑", "endpoints", "源、目的地址及路由域", "用 swtele_path 追踪源和目的间的逐跳路径，用 swtele_route 按目的 IP 或前缀、设备和 VRF 核实出口。用 swtele_topology 核对物理邻接，swtele_topology_peers 核对协议会话。检修交换机或链路时先核实目标，使用 swtele_impact 并传 maintenance=true。只知道聚合组且要拔一根时，若工具支持则传 each-member=true 逐根推演，否则请确认物理成员。沿用同一批次和设备键，通过 swtele_dependencies 核对上下游，按需用 swtele_redundancy 检查聚合与堆叠。区分新增失联、冗余下降、原有异常和待核项，不用 MAC 数量推算用户数。记录批次和逐段观测，标明路径中断的位置。"},
	{"swtele_health_review", "比较批次与排查运行风险", "scope", "批次、设备、端口或时间窗", "用 swtele_ledger_list 选批次，swtele_ledger_diff 比较两个已发布批次。结合 swtele_health、swtele_risk 和 swtele_trend 核查端口变化、告警与指标时间窗，列出未覆盖或不可比较项。需要连续采样时交由运维执行巡检。"},
	{"swtele_catalog_review", "核对清单并交接维护", "request", "对象、变更意图及环境", "先用 swtele_inventory_show、swtele_network_subnet_show 或 swtele_topology_map 核实对象及来源。按请求取得对应工具返回的 requires_operator 和 CLI 参数，如 swtele_inventory_update。需要刷新 Netdisco 时使用 swtele_inventory_sync 获取人工命令。返回命令和目标环境，说明正式维护由运维人员执行。"},
}
